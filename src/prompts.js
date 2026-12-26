// Ready-made prompts. People pick one in their AI app, for example from its
// slash-command menu, and the app sends the finished text to its own AI.
//
// Whatever someone fills in passes through risks.dev, so prompts only ask for a
// short topic, never for an email, a log or anything else that could be private.
import { badParams } from "./rpc.js";

const MAX_TOPIC = 100;
const PRIVATE = "Keep what I share in this chat. Don't put names, addresses, passwords, log lines or message text in a risks.dev search.";
const ASK_FIRST = "Don't run, change or send anything until I say yes.";

// name: [title, description, [input, what to put in it] or null, text]
const PROMPTS = {
  triage_phishing_email: [
    "Triage a phishing email",
    "Work through a suspicious email and decide what to do about it.",
    null,
    () => `Help me check a suspicious email.

1. Read the risks.dev guide "investigating-phishing-email-incident" with get_skill.
2. Ask me for the sender, the headers, the link addresses and the attachment names. Don't open any link or attachment.
3. Work through the checks in the guide that fit, and tell me what each one shows.
4. Say how likely it is to be phishing, and why.
5. List what to do next, most urgent first: who to tell, what to block and which accounts to check.

${PRIVATE} ${ASK_FIRST}`,
  ],
  map_logs_to_attack: [
    "Map logs to MITRE ATT&CK",
    "Match suspicious log entries to MITRE ATT&CK techniques.",
    ["log_source", "The kind of log, such as Windows Security events or AWS CloudTrail"],
    (source) => `Help me map activity in ${source} logs to MITRE ATT&CK.

1. Read the risks.dev guide "mapping-mitre-attack-techniques" with get_skill, and use search_skills to find a guide on analyzing ${source} logs.
2. Ask me for the log entries.
3. For each suspicious entry, give the technique ID, the part of the entry that points to it, how sure you are, and what would confirm it.
4. Say so when an entry looks normal, or when there isn't enough to tell.
5. Finish with what to look at next.

${PRIVATE}`,
  ],
  plan_incident_response: [
    "Plan an incident response",
    "Write a short response plan for one kind of incident.",
    ["incident_type", "The kind of incident, such as ransomware or a stolen cloud key"],
    (incident) => `Write an incident response plan for ${incident}.

1. Read the risks.dev guide "building-incident-response-playbook" with get_skill, and use search_skills to find a guide on responding to ${incident}.
2. Ask me what systems we have, who would respond and which rules we have to follow.
3. Write a plan for the first hour, the first day and the first week: who does what, how to contain the problem without losing evidence, and how to recover.
4. Say when to bring in a lawyer, an insurer, a regulator or the police.
5. Mark every step that could interrupt a system or alert people as "get approval first".

${PRIVATE} ${ASK_FIRST}`,
  ],
  harden_system: [
    "Harden a system",
    "Get a checklist for making one kind of system safer.",
    ["system", "What to harden, such as Ubuntu servers, Docker containers or an AWS account"],
    (system) => `Help me harden ${system}.

1. Use search_skills on risks.dev to find a guide on hardening ${system}, and read the best match with get_skill.
2. Ask me how it's set up and what must keep working.
3. Give me a checklist, starting with what lowers the risk most. For each item, include the setting or command, how to check that it worked and how to undo it.
4. Say which items could break something, and suggest trying those on a test system first.

${PRIVATE} ${ASK_FIRST}`,
  ],
  prepare_for_audit: [
    "Prepare for a security audit",
    "Plan for an assessment such as SOC 2, ISO 27001 or CMMC.",
    ["framework", "The audit or framework, such as CMMC Level 2 or SOC 2 Type 2"],
    (framework) => `Help me prepare for ${framework}.

1. Use search_skills on risks.dev to find a guide on ${framework}, and read the best match with get_skill.
2. Ask me what our organization does, what's in scope and when the audit is.
3. List the requirements we're most likely to miss and the evidence an assessor will ask for.
4. Turn that into a plan by week, with who should own each part.
5. Tell me what to check against the official text, because a guide can be out of date, and what needs a qualified assessor or a lawyer.

${PRIVATE}`,
  ],
  write_detection_rule: [
    "Write a detection rule",
    "Write and test a Sigma rule for one kind of activity.",
    ["activity", "What to detect, such as password spraying or T1110.003"],
    (activity) => `Write a detection rule for ${activity}.

1. Read the risks.dev guide "building-detection-rules-with-sigma" with get_skill, and use search_skills to find a guide on detecting ${activity}.
2. Ask me which logs I collect and which search tool I use.
3. Write one Sigma rule. Explain what it catches, what it misses and what could set it off by mistake.
4. Tell me how to test it safely on systems I'm allowed to test.

${PRIVATE} ${ASK_FIRST}`,
  ],
};

const list = Object.entries(PROMPTS).map(([name, [title, description, input]]) => ({
  name,
  title,
  description,
  arguments: input ? [{ name: input[0], description: `${input[1]}. ${MAX_TOPIC} characters at most, and nothing private.`, required: true }] : [],
}));

export const listPrompts = () => ({ prompts: list });

export function getPrompt(params) {
  const { name, arguments: given } = params ?? {};
  if (typeof name !== "string" || !Object.hasOwn(PROMPTS, name)) {
    throw badParams(`there's no prompt with that name. Use one of: ${Object.keys(PROMPTS).join(", ")}`);
  }
  const [, description, input, write] = PROMPTS[name];
  let topic;
  if (input) {
    const value = given?.[input[0]];
    if (typeof value !== "string" || !value.trim()) throw badParams(`${input[0]} is required. ${input[1]}`);
    // One short line, so it can only be a topic.
    topic = value.replace(/[\s\p{C}]+/gu, " ").trim();
    if (topic.length > MAX_TOPIC) throw badParams(`${input[0]} is too long. Use ${MAX_TOPIC} characters or fewer, and leave out anything private`);
  }
  return { description, messages: [{ role: "user", content: { type: "text", text: write(topic) } }] };
}
