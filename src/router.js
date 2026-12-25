// Skill routing — pure logic, no Worker or network dependencies.
// Given the enriched index, pick the few skills that fit a query so the
// customer's AI never has to sift through all 818.

const STOP = new Set([
  "the", "a", "an", "and", "or", "for", "to", "of", "in", "on", "with",
  "how", "do", "i", "my", "is", "are", "find", "use", "using", "get",
  "security", "skill", "skills",
]);

export function tokenize(text) {
  return (text || "")
    .toLowerCase()
    .split(/[^a-z0-9.+_-]+/)
    .filter((t) => t.length > 1 && !STOP.has(t));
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

// Score one skill against the query tokens.
function scoreSkill(skill, tokens, phrase) {
  const p = prepare(skill);
  let score = 0;
  for (const tok of tokens) {
    if (!p.all.includes(tok)) continue;
    if (p.nameWords.has(tok)) score += 10;
    else if (p.name.includes(tok)) score += 6;
    if (p.tags.has(tok)) score += 6;
    else if (p.tagText.includes(tok)) score += 3;
    if (p.subWords.has(tok)) score += 5;
    else if (p.sub.includes(tok)) score += 2;
    if (p.mitreText.includes(tok)) score += 6;
    if (p.nistText.includes(tok)) score += 4;
    if (p.atlasText.includes(tok)) score += 6;
    if (p.aiRmfText.includes(tok)) score += 4;
    if (p.desc.includes(tok)) score += 2;
  }
  // Whole-phrase bonus: the query, verbatim, inside the description or name.
  // (If it is, its words matched above, so a zero score can skip this slow check.)
  if (score && phrase.length > 3 && (p.desc.includes(phrase) || p.name.includes(phrase))) score += 8;
  return score;
}

const DEFAULT_LIMIT = 8;
const MAX_LIMIT = 25;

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
  const scored = pool
    .map((sk) => ({ sk, score: scoreSkill(sk, tokens, phrase) }))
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
