// Tests a new guide in search before it's added: can people find it, and does it
// push a guide we already have out of first place?
import { searchSkills } from "../src/router.js";

const plain = (name) => name.replaceAll("-", " ");

// What someone could type to find a guide.
export const searchesFor = (guide) => [
  plain(guide.name),
  guide.description.split(/[.;](?:\s|$)/)[0].slice(0, 200),
  `What should I do about ${plain(guide.name).split(" ").slice(1).join(" ")}?`,
];

const firstFor = (index, search) => searchSkills(index, search, { limit: 1 })[0]?.name;

// Which guide comes first for each of those searches today. Takes a few seconds
// for the whole library, so do it once and test every new guide against it.
export const firstPlaces = (index) =>
  index.skills.flatMap((guide) => searchesFor(guide).map((search) => ({ guide: guide.name, search, first: firstFor(index, search) })));

// places: the new guide's place for each of its own searches, 0 if it isn't in the top 25.
// pushedOut: guides that come first for their own search now, and wouldn't any more.
export function backtest(guide, index, today) {
  const without = index.skills.filter((s) => s.name !== guide.name);
  const withIt = { skills: [...without, guide].sort((a, b) => (a.name < b.name ? -1 : 1)) };
  const places = searchesFor(guide).map((search) => searchSkills(withIt, search, { limit: 25 }).findIndex((s) => s.name === guide.name) + 1);
  const pushedOut = today.filter(({ guide: own, search, first }) => own === first && own !== guide.name && firstFor(withIt, search) !== own);
  return { places, pushedOut };
}
