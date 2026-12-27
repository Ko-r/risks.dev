// Skill routing — pure logic, no Worker or network dependencies.
// Given the enriched index, pick the few skills that fit a query so the
// customer's AI never has to sift through all of them.

import { COMMON, guesses, ID, LONGEST_PHRASE, meaningsOf, phraseKey, stem, stemsOf, STOP, tokenize, wordsOf } from "./words.js";

export { tokenize };

// What the search needs to know about a guide. Worked out once, so the two libraries share it.
const read = new WeakMap();
function readGuide(skill) {
  let guide = read.get(skill);
  if (!guide) {
    const name = wordsOf(skill.name);
    // A guide filed under incident response often isn't tagged that way too.
    const tags = wordsOf([...(skill.tags || []), skill.subdomain].join(" "));
    const description = wordsOf(skill.description);
    // How well each word fits, from 0 to 1. One in the name says more than one in the
    // description, and the most if the name has few other words.
    const points = new Map();
    const add = (stems, worth) => {
      for (const s of new Set(stems)) points.set(s, (points.get(s) || 0) + worth);
    };
    const nameStems = stemsOf(name);
    add(nameStems, 5 / (0.4 + 0.12 * nameStems.length));
    add(stemsOf(tags), 3);
    add(stemsOf(description), 1);
    for (const [s, p] of points) points.set(s, p / (p + 1.2));
    // Some IDs stand only in the name or the description.
    const listed = [skill.mitre_attack, skill.nist_csf, skill.atlas_techniques, skill.nist_ai_rmf].flatMap((ids) => ids || []);
    const ids = new Set(listed.map((id) => id.toLowerCase()));
    for (const word of [...name, ...tags, ...description]) if (ID.test(word)) ids.add(word);
    guide = { name: name.join(" "), fits: points, ids };
    read.set(skill, guide);
  }
  return guide;
}

// For each word and ID of a library: the guides that have it, as [guide, fit, guide, fit, ...].
// Worked out once, while the Worker starts, so a search only looks at guides with its words.
const prepared = new WeakMap();
function prepare(index) {
  let p = prepared.get(index);
  if (!p) {
    p = { skills: index.skills, total: index.skills.length, words: new Map(), ids: new Map(), names: new Map() };
    const add = (map, key, guide, fit) => {
      const list = map.get(key);
      if (list) list.push(guide, fit);
      else map.set(key, [guide, fit]);
    };
    index.skills.forEach((skill, i) => {
      const { name, fits, ids } = readGuide(skill);
      p.names.set(name, i);
      for (const [s, fit] of fits) add(p.words, s, i, fit);
      for (const id of ids) add(p.ids, id, i, 1);
      // Someone who asks for T1555 can also use a guide about T1555.003.
      const parents = new Set([...ids].filter((id) => /\.\d{3}$/.test(id)).map((id) => id.slice(0, -4)));
      for (const id of parents) if (!ids.has(id)) add(p.ids, id, i, 0.9);
    });
    prepared.set(index, p);
  }
  return p;
}

// The guides that have all of these words, in the same form. Undefined if there are none.
function guidesWith(p, stems) {
  const lists = stems.map((s) => p.words.get(s));
  if (!lists.length || lists.includes(undefined)) return undefined;
  if (lists.length === 1) return lists[0];
  const sums = new Map();
  lists.forEach((list, n) => {
    for (let k = 0; k < list.length; k += 2) {
      const [times, sum] = sums.get(list[k]) ?? [0, 0];
      if (times === n) sums.set(list[k], [n + 1, sum + list[k + 1]]);
    }
  });
  const all = [...sums].filter(([, [times]]) => times === lists.length).flatMap(([guide, [times, sum]]) => [guide, sum / times]);
  return all.length ? all : undefined;
}

// How much a word counts: the fewer guides have it, the more.
const rarity = (uses, total) => Math.log(1 + (total - uses + 0.5) / (uses + 0.5));

// What a guide gets for having the whole search word for word, as a share of what its words count.
const WHOLE_SEARCH = 0.4;

// The whole search, such as "known exploited vulnerabilities", for finding it in a guide.
// Without the filler words around it, but "security" is part of a term, as in "API security".
function phraseOf(words) {
  const says = (word) => word === "security" || !STOP.has(word);
  const phrase = words.slice(words.findIndex(says), words.findLastIndex(says) + 1);
  const escaped = phrase.map((word) => word.replace(/[.+]/g, "\\$&"));
  return phrase.length > 1 ? new RegExp(`(?<![a-z0-9+])${escaped.join("[^a-z0-9+]+")}`, "i") : undefined;
}

// Every guide's score for a search.
function scoreAll(p, words) {
  const scores = new Float64Array(p.total);
  const has = new Uint8Array(p.total); // how many of the words each guide has
  let known = 0; // how many of them any guide has
  let worth = 0; // what they count together
  const seen = new Set();
  let counted = 0;
  for (let i = 0; i < words.length && counted < MAX_WORDS; i++) {
    const word = words[i];
    const own = stem(word);
    const rest = words.slice(i, i + 3 * LONGEST_PHRASE);
    // What this word can mean, each with how much that counts. The best fit counts, not the sum.
    const meanings = [];
    const add = (terms, weight) => {
      const guides = guidesWith(p, terms);
      if (!guides) return 0;
      const most = weight * rarity(guides.length / 2, p.total);
      meanings.push([guides, most]);
      return most;
    };
    if (!STOP.has(word) && word.length > 1) {
      if (!seen.has(own)) {
        counted++;
        const common = COMMON.has(word);
        worth += add([own], common ? 0.25 : 1);
        const guides = p.words.get(own) ?? [];
        if (guides.length) known++;
        for (let k = 0; k < guides.length; k += 2) has[guides[k]]++;
        if (!common && !p.words.has(own) && !meaningsOf([word]).length) for (const guess of guesses(word)) add([guess], 0.8);
      }
      // Without the filler words, for "steal our passwords".
      addPhrases(rest.filter((next) => !STOP.has(next)));
    }
    // As typed, for "break in".
    addPhrases(rest);
    // "take over" is also "takeover". But "in it" isn't "init".
    const joined = stem(word + (rest[1] ?? ""));
    if (!STOP.has(word) && !STOP.has(rest[1]) && !seen.has(joined)) {
      seen.add(joined);
      add([joined], 1);
    }

    function addPhrases(next) {
      for (let n = 1; n <= LONGEST_PHRASE && n <= next.length; n++) {
        const phrase = next.slice(0, n);
        const key = phraseKey(phrase);
        if (seen.has(key)) continue;
        seen.add(key);
        for (const terms of meaningsOf(phrase)) add(terms, 0.8);
      }
    }

    const best = new Map();
    for (const [guides, weight] of meanings) {
      for (let k = 0; k < guides.length; k += 2) {
        const score = weight * guides[k + 1];
        if (score > (best.get(guides[k]) || 0)) best.set(guides[k], score);
      }
    }
    for (const [guide, score] of best) scores[guide] += score;
    // Someone who gives an ID wants the guides that carry it, whatever else they say.
    const carry = p.ids.get(word) ?? [];
    for (let k = 0; k < carry.length; k += 2) scores[carry[k]] += 50 * carry[k + 1];
  }
  // Only a guide that has every known word can have the whole search. The last one may be unfinished.
  const phrase = phraseOf(words);
  if (phrase && worth) {
    p.skills.forEach(({ name, tags, description }, i) => {
      if (has[i] === known && [name, ...(tags || []), description].some((text) => phrase.test(text))) scores[i] += WHOLE_SEARCH * worth;
    });
  }
  // Someone who types a guide's name wants that guide, not one with a longer name.
  const named = p.names.get(words.join(" "));
  if (named !== undefined) scores[named] += 100;
  return scores;
}

export const DEFAULT_LIMIT = 8;
export const MAX_LIMIT = 25;
// Each word adds to the time a search takes, and Cloudflare's free plan allows 10 ms.
const MAX_WORDS = 40;

function clampLimit(limit) {
  const n = Math.trunc(Number(limit ?? DEFAULT_LIMIT));
  return Number.isFinite(n) ? Math.max(1, Math.min(n, MAX_LIMIT)) : DEFAULT_LIMIT;
}

export function searchSkills(index, query, { limit, subdomain } = {}) {
  const max = clampLimit(limit);
  const subject = (subdomain || "").toLowerCase();
  const inSubject = (skill) => !subject || (skill.subdomain || "").toLowerCase() === subject;
  if (tokenize(query).length === 0) {
    // No usable query: return the first guides (useful with a subdomain filter).
    return index.skills.filter(inSubject).slice(0, max).map((skill) => ({ ...skill, score: 0 }));
  }
  const scores = scoreAll(prepare(index), wordsOf(query));
  return index.skills
    .map((skill, i) => ({ skill, score: scores[i] }))
    .filter(({ skill, score }) => score > 0 && inSubject(skill))
    .sort((a, b) => b.score - a.score)
    .slice(0, max)
    .map(({ skill, score }) => ({
      name: skill.name,
      description: skill.description,
      subdomain: skill.subdomain,
      tags: skill.tags,
      score,
    }));
}

export function listSubdomains(index) {
  const counts = {};
  for (const sk of index.skills) {
    const s = sk.subdomain || "unspecified";
    counts[s] = (counts[s] || 0) + 1;
  }
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([subdomain, count]) => ({ subdomain, count }));
}

export function getSkillMeta(index, name) {
  return index.skills.find((sk) => sk.name === name) || null;
}

// How many guides carry each value of a list, such as a tag. Most used first.
export function countValues(index, valuesOf) {
  const counts = new Map();
  for (const skill of index.skills) {
    for (const value of new Set(valuesOf(skill))) counts.set(value, (counts.get(value) || 0) + 1);
  }
  return [...counts]
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || (a.value < b.value ? -1 : 1));
}

// Every guide's tags and name words, and how many guides use each. Worked out
// once for each library.
const shared = new WeakMap();
function sharedWords(index) {
  let s = shared.get(index);
  if (!s) {
    const words = new Map(
      index.skills.map((skill) => {
        const name = skill.name.toLowerCase().split(/[-_]/).filter((w) => !STOP.has(w));
        const tags = (skill.tags || []).map((t) => `tag ${t.toLowerCase()}`);
        return [skill, new Set([...tags, ...name.map((w) => `name ${w}`)])];
      })
    );
    const uses = new Map(countValues(index, (skill) => words.get(skill)).map(({ value, count }) => [value, count]));
    shared.set(index, (s = { words, uses }));
  }
  return s;
}

// The guides most like this one: those sharing its tags and name words. The
// fewer guides use a word, the more it counts.
export function relatedSkills(index, name, limit = 5) {
  const skill = getSkillMeta(index, name);
  if (!skill) return [];
  const { words, uses } = sharedWords(index);
  const own = [...words.get(skill)];
  return index.skills
    .filter((other) => other !== skill)
    .map((other) => ({ other, score: own.reduce((sum, w) => sum + (words.get(other).has(w) ? 1 / uses.get(w) : 0), 0) }))
    .filter((x) => x.score > 0)
    // Between equals, one on the same subject comes first.
    .map((x) => ({ ...x, score: x.score + (x.other.subdomain === skill.subdomain ? 0.02 : 0) }))
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((x) => x.other);
}
