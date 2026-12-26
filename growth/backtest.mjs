// Tests a new guide in search before it's added: can people find it, and does it
// push a guide we already have out of first place?
import { searchSkills } from "../src/router.js";

const plain = (name) => name.replaceAll("-", " ");

// What someone could type to find a guide.
export const searchesFor = (guide) => [
  plain(guide.name),
  guide.description.split(/[.;]/)[0].slice(0, 200),
  `What should I do about ${plain(guide.name).split(" ").slice(1).join(" ")}?`,
];

// Which guide comes first for each of those searches today. Takes a few seconds
// for the whole library, so do it once and test every new guide against it.
export const firstPlaces = (index) =>
  index.skills.flatMap((guide) =>
    searchesFor(guide).map((search) => {
      const [first] = searchSkills(index, search, { limit: 1 });
      return { guide: guide.name, search, first: first?.name, score: first?.score ?? 0 };
    })
  );

// places: the new guide's place for each of its own searches, 0 if it isn't in the top 25.
// pushedOut: guides that come first for their own search now, and wouldn't any more.
export function backtest(guide, index, today) {
  const without = index.skills.filter((s) => s.name !== guide.name);
  const withIt = { skills: [...without, guide].sort((a, b) => (a.name < b.name ? -1 : 1)) };
  const places = searchesFor(guide).map((search) => searchSkills(withIt, search, { limit: 25 }).findIndex((s) => s.name === guide.name) + 1);
  // In a library of one, every word counts in full. So this is the most the new guide could
  // ever score, and only if that's enough to come first is the slower, real search needed.
  const alone = { skills: [guide] };
  const pushedOut = today.filter(({ guide: own, search, first, score }) => {
    if (own !== first || own === guide.name) return false;
    const most = searchSkills(alone, search)[0]?.score ?? 0;
    return most >= score && searchSkills(withIt, search, { limit: 1 })[0].name !== own;
  });
  return { places, pushedOut };
}
