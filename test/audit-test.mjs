// Checks the audit's own rules against small, made-up inputs. Runs fully offline,
// never touches public/skills/ or the network, and never starts an interpreter.
import {
  badReferences, codeToParse, fencedBlocks, fillIn, hash, idProblems, jsonProblem,
  keyOf, kqlProblem, linksIn, mark, wrongCounts, yamlProblem,
} from "../scripts/audit.mjs";

let pass = 0, fail = 0;
const ok = (name, isOk) => { isOk ? pass++ : fail++; console.log(`${isOk ? "PASS" : "FAIL"}  ${name}`); };
const noProblems = (name, list) => { list.length ? fail++ : pass++; console.log(`${list.length ? "FAIL" : "PASS"}  ${name}${list.length ? `: ${JSON.stringify(list).slice(0, 200)}` : ""}`); };

// ---------- fencedBlocks / codeToParse ----------

ok("reads a labelled fence", fencedBlocks("text\n```python\nx = 1\n```\nmore").length === 1);
ok("reads label and code", (() => { const [b] = fencedBlocks("```js\nconst x = 1;\n```"); return b.label === "js" && b.code === "const x = 1;"; })());
ok("tracks the right starting line", (() => { const [b] = fencedBlocks("one\ntwo\n```python\nthree\n```"); return b.line === 4; })());
ok("reads an indented fence and dedents it", (() => { const [b] = fencedBlocks("  ```python\n  x = 1\n  y = 2\n  ```"); return b.code === "x = 1\ny = 2"; })());
ok("needs a closing fence of the same or longer length", fencedBlocks("````python\nx\n```\n````").length === 1);
ok("a shorter closing fence doesn't close it", fencedBlocks("````python\nx\n```\nstill inside\n````")[0].code.includes("still inside"));
ok("ignores text with no fences", fencedBlocks("just text, no code here").length === 0);

ok("maps a python label to the python parser", codeToParse("```python\nx = 1\n```")[0].lang === "python");
ok("maps bash/sh/zsh to shell", ["bash", "sh", "zsh"].every((l) => codeToParse(`\`\`\`${l}\nx\n\`\`\``)[0].lang === "shell"));
ok("skips a language it doesn't know, like spl", codeToParse("```spl\nindex=main\n```").length === 0);
ok("skips a terminal transcript shown as bash", codeToParse("```bash\n$ ls\nfile.txt\n```").length === 0);
ok("skips an msf6 console transcript", codeToParse("```\nmsf6 exploit(x)> set RHOSTS 1.2.3.4\n```").length === 0);
ok("pulls python out of a bash heredoc", (() => {
  const found = codeToParse("```bash\npython3 << 'EOF'\nimport os\nEOF\n```");
  return found.some((b) => b.lang === "python" && b.code.trim() === "import os");
})());

ok("fillIn replaces a placeholder", fillIn("curl <your-token>") === "curl PLACEHOLDER");
ok("fillIn leaves a real comparison alone", fillIn("if (a < b)") === "if (a < b)");

// ---------- jsonProblem / yamlProblem / kqlProblem ----------

noProblems("accepts plain JSON", [jsonProblem('{"a": 1}')].filter(Boolean));
noProblems("accepts JSON with a line comment", [jsonProblem('{\n  "a": 1 // a comment\n}')].filter(Boolean));
noProblems("accepts one object per line", [jsonProblem('{"a": 1}\n{"b": 2}')].filter(Boolean));
ok("catches real broken JSON", jsonProblem("PUT /api/users/123\n{\"a\": 1}") !== null);

noProblems("accepts plain YAML", [yamlProblem("a: 1\nb: 2")].filter(Boolean));
noProblems("leaves a Jinja/Helm template alone", [yamlProblem("a: {{ .Values.x }}")].filter(Boolean));
ok("catches a bad compact mapping", yamlProblem("- index: sysmon, sourcetype: Foo\n  more: 1\n    nested: bad") !== null);

ok("catches a -- comment in KQL", kqlProblem("-- a comment\nSecurityEvent") !== null);
noProblems("accepts a // comment in KQL", [kqlProblem("// a comment\nSecurityEvent")].filter(Boolean));

// ---------- badReferences ----------

{
  const names = new Set(["detecting-real-guide", "implementing-other-real-guide"]);
  const bothDefensive = new Set(["detecting-real-guide", "implementing-other-real-guide"]);
  noProblems("a real reference to a guide in the same list is fine", badReferences("detecting-real-guide", "See implementing-other-real-guide.", names, bothDefensive));
  ok("catches a reference to a guide that doesn't exist", badReferences("detecting-real-guide", "See implementing-made-up-guide-name.", names, bothDefensive).length === 1);
  ok("catches a defensive guide pointing to a non-defensive one", badReferences("detecting-real-guide", "See implementing-other-real-guide.", names, new Set(["detecting-real-guide"])).length === 1);
  ok("doesn't flag a guide's own name", badReferences("detecting-real-guide", "This is about detecting-real-guide.", names, bothDefensive).length === 0);
}

// ---------- wrongCounts ----------

ok("accepts a count that's in the allowed list", wrongCounts("We have 828 guides.", [828, 648, 180]).length === 0);
ok("catches a stale count", wrongCounts("We have 800 guides.", [828, 648, 180]).length === 1);
ok("accepts 'more than' and 'over' a round number", wrongCounts("More than 800 step-by-step security guides, over 640 guides.", [828]).length === 0);
ok("ignores a number that isn't about guides", wrongCounts("It took 800 seconds.", [828, 648, 180]).length === 0);

// ---------- idProblems ----------

{
  const ids = {
    attack: { T1234: ["Real Technique", ""], T1999: ["Old Technique", "revoked"] },
    atlas: { "AML.T0001": "Real ATLAS Technique" },
    csf: ["GV.OC-01"],
    withdrawn: ["PR.DS-06"],
    airmf: ["GOVERN-1.1"],
    d3fend: ["Access Mediation"],
  };
  ok("accepts a current ATT&CK ID", idProblems("Uses T1234 here.", ids).length === 0);
  ok("catches an ID that isn't real", idProblems("Uses T0000 here.", ids).length === 1);
  ok("catches a revoked ID", idProblems("Uses T1999 here.", ids).length === 1);
  ok("catches an unknown ATLAS ID", idProblems("Uses AML.T9999 here.", ids).length === 1);
  ok("catches a withdrawn CSF subcategory", idProblems("Uses PR.DS-06 here.", ids).length === 1);
  ok("doesn't flag a line that explains the retirement itself", idProblems("T1999 is revoked, formerly Old Technique.", ids).length === 0);
}

// ---------- linksIn ----------

ok("finds a real link in prose", linksIn("See https://example-real-site.org/page for more.").length === 1);
ok("skips an example.com placeholder", linksIn("See https://example.com/page").length === 0);
ok("skips a templated host", linksIn("curl https://{tenant}.service.com/").length === 0);
ok("skips made-up packages and organizations", linksIn("See https://registry.npmjs.org/@acme%2finternal-utils and https://github.com/myorg/app.").length === 0);
ok("skips a bare IP address", linksIn("curl http://127.0.0.1:8080/").length === 0);
ok("keeps a download link inside a code block", linksIn("```bash\ncurl -o f.zip https://good-host.example-real-site.org/f.zip\n```").length === 1);
ok("skips an unrelated URL inside code, like an API base", linksIn("```bash\ncurl https://api.real-service.org/v1/users\n```").length === 0);

// ---------- NEW/KNOWN marking ----------

{
  const f = { check: "code", guide: "some-guide", text: "x = 1", problem: "bad", broken: true };
  const key = keyOf(f);
  ok("the same finding keys the same way twice", keyOf(f) === key);
  ok("a different guide makes a different key", keyOf({ ...f, guide: "other-guide" }) !== key);
  const [marked] = mark([f], {});
  ok("an unseen finding is marked fresh", marked.fresh === true);
  const [known] = mark([f], { [key]: "bad" });
  ok("a remembered finding is not marked fresh", known.fresh === false);
}

ok("hash is short and stable", hash("same text") === hash("same text") && hash("same text").length <= 16);
ok("hash differs for different text", hash("a") !== hash("b"));

console.log(`\n${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;
