// Skill routing — pure logic, no Worker or network dependencies.
// Given the enriched index, pick the few skills that fit a query so the
// customer's AI never has to sift through all of them.

// Words too general to pick a guide by. Short ones would also match inside other
// words, such as "our" in "source".
const STOP = new Set(`
  a an the and or for to of in on at by from into with without as if it its be is are was were has have had
  i me my we us our you your they their this that these those some any all no not
  how what which when where who why do does did can could should would will may
  find search show give tell list read get need want help make please about using use
  walk through explain learn know look looking best way cover covers covering step steps
  guide guides security skill skills
`.trim().split(/\s+/));

export function tokenize(text) {
  const words = (text || "")
    .toLowerCase()
    .split(/[^a-z0-9.+_-]+/)
    .map((t) => t.replace(/^[._-]+|[._-]+$/g, "")); // the full stop after a sentence isn't part of the word
  return [...new Set(words)].filter((t) => t.length > 1 && !STOP.has(t));
}

// MITRE ATT&CK and ATLAS techniques, NIST CSF and NIST AI RMF, such as T1555.003,
// AML.T0051, DE.CM-01 and MEASURE-2.7.
const ID = /^(?:(?:aml\.)?t\d{4}(?:\.\d{3})?|(?:gv|id|pr|de|rs|rc)\.[a-z]{2}-\d{1,2}|(?:govern|map|measure|manage)-\d\.\d{1,2})$/;

// The forms a search word can take in a guide: "secure" is "securing" in a name,
// and "containers" is "container". Every form starts with the stem, so a guide
// without the stem can be skipped after one check.
function forms(word) {
  if (ID.test(word)) return { stem: word, exact: word, isId: true };
  if (word.startsWith("respond")) return { stem: "respon", exact: word, other: "response" };
  const stem = word.slice(0, -1);
  if (word.length > 4 && word.endsWith("e")) return { stem, exact: word, other: `${stem}ing` };
  if (word.length > 4 && /[^s]s$/.test(word)) return { stem, exact: word, other: stem };
  return { stem: word, exact: word };
}

// Lowercased, pre-split fields for each skill, worked out once and reused.
// Doing this on every search used up most of the Worker's CPU allowance.
const prepared = new WeakMap();
function prepare(skill) {
  let p = prepared.get(skill);
  if (!p) {
    const lower = (list) => (list || []).map((t) => t.toLowerCase());
    const name = (skill.name || "").toLowerCase();
    const sub = (skill.subdomain || "").toLowerCase();
    const tags = lower(skill.tags);
    p = {
      name,
      nameWords: new Set(name.split(/[-_]/)),
      sub,
      subWords: new Set(sub.split(/[-_]/)),
      desc: (skill.description || "").toLowerCase(),
      // Joined with a newline, which no search word contains.
      tags: new Set(tags),
      tagText: tags.join("\n"),
      mitreText: lower(skill.mitre_attack).join("\n"),
      nistText: lower(skill.nist_csf).join("\n"),
      // MITRE ATLAS (AI/ML attack ids, e.g. AML.T0051) and NIST AI RMF, for
      // AI-security guides. Present on a subset of guides; empty otherwise.
      atlasText: lower(skill.atlas_techniques).join("\n"),
      aiRmfText: lower(skill.nist_ai_rmf).join("\n"),
    };
    p.all = [p.name, p.sub, p.desc, p.tagText, p.mitreText, p.nistText, p.atlasText, p.aiRmfText].join("\n");
    prepared.set(skill, p);
  }
  return p;
}

// How well one form of a word fits a guide.
function scoreForm(p, word) {
  let score = 0;
  if (p.nameWords.has(word)) score += 10;
  else if (p.name.includes(word)) score += 6;
  if (p.tags.has(word)) score += 6;
  else if (p.tagText.includes(word)) score += 3;
  if (p.subWords.has(word)) score += 5;
  else if (p.sub.includes(word)) score += 2;
  if (p.mitreText.includes(word)) score += 6;
  if (p.nistText.includes(word)) score += 4;
  if (p.atlasText.includes(word)) score += 6;
  if (p.aiRmfText.includes(word)) score += 4;
  if (p.desc.includes(word)) score += 2;
  return score;
}

function scoreWord(p, { stem, exact, other, isId }) {
  if (!p.all.includes(stem)) return 0;
  const score = scoreForm(p, exact);
  // Someone who gives an ID wants the guides that carry it, whatever else they say.
  if (isId) return score + 50;
  // The word as typed counts a little more than another form of it.
  return other ? Math.max(score, 0.9 * scoreForm(p, other)) : score;
}

// How much a word counts: in full if only one guide has it, about a tenth if they
// all do, and nothing if none does. An ID always counts in full.
const weightOf = ({ isId }, uses, total) => (isId ? 1 : uses && Math.log(1 + total / uses) / Math.log(1 + total));

// Every guide's score for a query. guides: what prepare() made of each skill.
// words: what forms() made of each query word.
function scoreAll(guides, words, phrase) {
  const uses = words.map(() => 0); // how many guides have each word
  const found = guides.map((p) =>
    words.map((word, w) => {
      const score = scoreWord(p, word);
      if (score) uses[w]++;
      return score;
    })
  );
  const weights = words.map((word, w) => weightOf(word, uses[w], guides.length));
  const name = phrase.split(/[^a-z0-9]+/).filter(Boolean).join("-");
  return guides.map((p, i) => {
    let score = found[i].reduce((sum, s, w) => sum + s * weights[w], 0);
    // Whole-phrase bonus: the query, verbatim, inside the description or name.
    // (If it is, its words matched above, so a zero score can skip this slow check.)
    if (score && phrase.length > 3 && (p.desc.includes(phrase) || p.name.includes(phrase))) score += 8;
    // Someone who types a guide's name wants that guide, not one with a longer name.
    if (p.name === name) score += 50;
    return score;
  });
}

export const DEFAULT_LIMIT = 8;
export const MAX_LIMIT = 25;
// Each word adds to the time a search takes, and Cloudflare's free plan allows 10 ms.
const MAX_WORDS = 20;

function clampLimit(limit) {
  const n = Math.trunc(Number(limit ?? DEFAULT_LIMIT));
  return Number.isFinite(n) ? Math.max(1, Math.min(n, MAX_LIMIT)) : DEFAULT_LIMIT;
}

export function searchSkills(index, query, { limit, subdomain } = {}) {
  const max = clampLimit(limit);
  const tokens = tokenize(query);
  const phrase = (query || "").toLowerCase().trim();
  let pool = index.skills;
  if (subdomain) {
    const s = subdomain.toLowerCase();
    pool = pool.filter((sk) => (sk.subdomain || "").toLowerCase() === s);
  }
  if (tokens.length === 0) {
    // No usable query: return the pool head (useful with a subdomain filter).
    return pool.slice(0, max).map((sk) => ({ ...sk, score: 0 }));
  }
  const scores = scoreAll(pool.map(prepare), tokens.slice(0, MAX_WORDS).map(forms), phrase);
  const scored = pool
    .map((sk, i) => ({ sk, score: scores[i] }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, max);
  return scored.map((x) => ({
    name: x.sk.name,
    description: x.sk.description,
    subdomain: x.sk.subdomain,
    tags: x.sk.tags,
    score: x.score,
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
        const { tags, nameWords } = prepare(skill);
        const name = [...nameWords].filter((w) => !STOP.has(w));
        return [skill, new Set([...[...tags].map((t) => `tag ${t}`), ...name.map((w) => `name ${w}`)])];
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
