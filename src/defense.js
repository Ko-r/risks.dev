// The defensive library: the full index without the guides that are mainly about
// attacking or penetration testing.
// defense-guides.json is a list of approved guides, so a newly added guide stays
// out of this library until someone reviews it and adds its name.

import index from "./skills-index.json" with { type: "json" };
import approved from "./defense-guides.json" with { type: "json" };
import { instructionsFor, SERVER_INFO } from "./mcp.js";

export const DEFENSE_PATH = "/defense/mcp";
export const DEFENSE_INFO = { ...SERVER_INFO, name: "security-guides-defense", title: "risks.dev Defensive Security Guides" };

const names = new Set(approved);
const skills = index.skills.filter((s) => names.has(s.name));
export const defenseIndex = { ...index, total: skills.length, skills };
export const DEFENSE = { index: defenseIndex, info: DEFENSE_INFO, instructions: instructionsFor(skills.length) };
