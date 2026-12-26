// Every guide as an MCP resource, and as a skill under the MCP Skills extension,
// so an app that supports either can open a guide by its address.
// https://modelcontextprotocol.io/extensions/skills/overview
//
// The lists hold a few common guides, because some apps put every listed skill
// in front of the AI in every chat. Any other guide opens by its address too.

import entries from "./skill-entries.json" with { type: "json" };
import featured from "./featured-guides.json" with { type: "json" };
import { getSkillMeta } from "./router.js";
import { badParams } from "./rpc.js";

export const SKILLS_EXTENSION = "io.modelcontextprotocol/skills";

const MARKDOWN = "text/markdown";
const address = (name) => `skill://${name}/SKILL.md`;

// The name of the guide at an address. Fails if this library doesn't have it.
function guideAt(params, index) {
  const uri = params?.uri;
  const name = typeof uri === "string" && /^skill:\/\/([a-z0-9]+(?:-[a-z0-9]+)*)\/SKILL\.md$/.exec(uri)?.[1];
  if (!name || !getSkillMeta(index, name)) {
    throw badParams("no guide at that address. Use search_skills to find a guide's name, then ask for skill://{name}/SKILL.md", typeof uri === "string" ? { uri: uri.slice(0, 200) } : undefined);
  }
  return name;
}

function skillEntry(name) {
  const { frontmatter, digest, size } = entries[name];
  return { uri: address(name), frontmatter, resources: [{ uri: address(name), digest, size }] };
}

const listed = (index) => featured.filter((name) => getSkillMeta(index, name));

export const listResources = (_, { index }) => ({
  resources: listed(index).map((name) => ({
    uri: address(name),
    name,
    description: getSkillMeta(index, name).description,
    mimeType: MARKDOWN,
    size: entries[name].size,
  })),
});

export const listResourceTemplates = (_, { index }) => ({
  resourceTemplates: [
    {
      uriTemplate: "skill://{name}/SKILL.md",
      name: "security-guide",
      title: "Security guide",
      description: `Any of the ${index.total} guides, by its exact name. search_skills finds names.`,
      mimeType: MARKDOWN,
    },
  ],
});

export async function readResource(params, { index, store }) {
  const text = await store(guideAt(params, index));
  if (!text) throw new Error("the guide's file didn't load");
  return { contents: [{ uri: params.uri, mimeType: MARKDOWN, text }] };
}

export const listSkills = (_, { index }) => ({ skills: listed(index).map(skillEntry) });
export const getSkill = (params, { index }) => ({ skill: skillEntry(guideAt(params, index)) });
