// People search in their own words: "scam", "hacked laptop", "get back our files".
// The guides say phishing, compromised endpoint and recovery. This list connects them.
//
// "guide words: everyday words" means that a search for an everyday word also finds the
// guides with the guide words. It works in that direction only. A term of several words,
// such as "lateral movement", finds the guides that have all of them.
//
// "word = other forms" means they're the same word. That works in both directions.
//
// Any form of a word will do: "steal" also covers "steals" and "stealing". Before you add
// a word, ask what else people mean by it. "Rule" isn't here, because it's as often a
// detection rule as a law.

export const EVERYDAY_WORDS = `
# The same word
kubernetes = k8s, kube
vulnerability = vuln
credential = cred
authentication = auth, authn, authentification
authorization = authz
configuration = config
repository = repo
database = db
exfiltration = exfil
reconnaissance = recon
penetration = pentest, pentester
cryptography = cryptographic, crypto
certificate = cert
administrator = admin
application = app
information = info
email = mail
mfa = 2fa
tls = ssl
ddos = dos

# People
attacker, threat actor, adversary: hacker, hackers, intruder, criminal, crook, thief, burglar
apt, threat actor: gang, hacker group, spies, nation state, state sponsored
insider: employee, staff, worker, coworker, colleague, personnel
third party, vendor, supply chain: supplier, partner, contractor
executive: boss, ceo, director, board
privileged: administrator, root, superuser
user: customer, client, visitor
devsecops, developer: programmer, coder

# Attacks
compromise, breach, intrusion: hacked, hack, hacks, hacking, break in, broken into, broke into, got in
malware: virus, trojan, worm, spyware, keylogger, infected, infection, adware, harmful program
ransomware: ransom, blackmail, extortion, locked files
phishing: scam, scammer, fraud, spam, fake email, fake message, fake login
social engineering: trick, fool, talk into, talked into, con man, manipulate, persuade
spoofing, impersonation: fake, pretend, imposter, impostor, disguise, forged
spoofing, dmarc: sender
typosquatting, brand: lookalike, look alike, copycat, similar name, similar domain, fake website, fake site, fake domain
business email compromise: boss, ceo, invoice, wire transfer, bank transfer
vishing: phone call, voice call
brute force, password spraying: guess, password guessing, try passwords
credential stuffing: reused password, reuse password, same password
credential dumping: password theft, steal password, stolen password
session hijacking: cookie, logged in, steal session
account takeover: hijack, take over, took over, taken over
exfiltration: steal, stolen, stole, theft, leak, smuggle, sneak out
lateral movement: spread, move around, other computers, other machines
privilege escalation: privesc, become admin, become root, get admin, get root, admin rights, more rights
persistence: survive, reboot, startup, autostart, come back, coming back, keeps coming
command and control, c2, beacon: cnc, botnet, call home, phone home, remote control, few minutes, every minute
living off the land, lolbins: built in, already installed, come with
evasion, obfuscation, covert: hide, hidden, sneaky, secretly, invisible, unnoticed, undetected, stealth, scrambled
denial of service, ddos: overload, flood, offline
man in the middle, mitm: eavesdrop, intercept, listen in, spy, snoop, sniff
cryptomining, cryptocurrency: bitcoin, mining, miner, coins
exploit, abuse: misuse, take advantage
cross site: another website, another site, other website, other site
backdoor: secret entrance
bypass: get around, circumvent
prompt injection, jailbreak: trick chatbot
supply chain, dependency, package: library, npm, pip, component

# Finding and stopping
detection: notice, spot, catch, recognize, discover
alert: alarm, warning, warn, notify, notification
false positive, alert fatigue, tuning: false alarm, too many alerts, noise, noisy
anomaly, suspicious, unusual: strange, weird, odd, abnormal, unexpected
monitoring: watch, track, eye, observe, surveillance
prevention: stop, stops, keep out
block, filtering: ban, deny, forbid
triage, prioritization: first step, first thing, urgent, priority, which first, what first
incident response: ir, emergency
incident response, breach: data breach
containment, isolation: quarantine, cut off
investigation: find out, figure out
root cause: how did, cause
remediation, patch: fix, repair, solve
patch: update, upgrade, outdated, old version
vulnerability: hole, weakness, weak spot, bug, flaw, loophole
misconfiguration: mistake, wrong settings, set up wrong, careless
configuration: setting, set up, option
benchmark, baseline: recommended settings, best practice, standard settings, checklist
hardening, secure: protect, lock down, tighten, safe, safer, stricter
penetration test: pen test, ethical hacking, hack ourselves, break into
red team, adversary emulation: practice attack, mock attack, simulated attack, pretend attack
tabletop, exercise, simulation: practice, drill, rehearse, game
honeypot, decoy, canary, deception: trap, bait, lure, fake system, fake server, fake file, fake document, fake account, fake password, fake admin
playbook: plan, checklist, procedure, runbook, who does what, instructions
awareness training: teach, educate, course
metrics, dashboard: measure, numbers, overview, chart, statistics, kpi
report: presentation, summary
risk: danger, dangerous, hazard
assessment: evaluate, how good, how secure, check up, checkup
scanning: scanner
asset, inventory, discovery: list of, what do we have, everything we have, find all
attack surface, exposure, external: exposed, outsider, reachable, from outside, open to the internet
osint, reconnaissance: public information, background check, footprint
dark web: darknet, dark net, sold online
attribution: behind, responsible, culprit
threat intelligence: cti
technique, ttp: method, tactic, trick
indicator, ioc: signs of, clue, trace, known bad, blacklist, blocklist

# Evidence
forensic, evidence: proof, prove, court, police, lawsuit, examine
chain of custody: court, lawyer, legal case
timeline: what happened, order of events, when did, sequence
artifact: trace, remains, leftover
deleted, recovery, carving: erased, wiped, undelete, lost files, deleted files, get back
shadow copy: restore point, previous versions
log, audit: record, history, who did, who changed, who deleted, who opened
event log: event viewer
centralized, siem: one place, single place, all logs
memory: ram
disk: hard drive, ssd
steganography, metadata: photo, picture, hidden message
reverse engineering: take apart, look inside, decompile, disassemble
static analysis: without running, without opening
sandbox, dynamic analysis: safe place, safely run, run safely, test environment
macro, office: word document, word file, excel, spreadsheet
lnk, jump list: shortcut, recently opened, recent files
scheduled task: cron, cronjob

# Accounts and access
credential: password, login, passcode, secret key
password: passphrase, passcode
authentication: login, log in, logon, log on, sign in, signing in, logged in
mfa, multi factor: two factor, second factor, otp, one time code, authenticator
passwordless, fido2: passkey, fingerprint, face id, biometric, without password, fido
single sign on, sso, saml: one login, federated
oauth: google login, facebook login, social login, third party app, connected app
privilege: rights, permission, root
least privilege: too much access, too many rights, minimum access
access control, authorization: permission, allowed, who can
access review: who has access, unused accounts, dormant accounts
rbac: role
just in time: temporary, temporarily, few hours, limited time
delegation: act for, act as, on behalf
privileged access, pam: admin account, admin password, shared account
service account: technical account, system account
lifecycle, offboarding, provisioning: people leave, leave the company, leaving, quit, fired, resign, ex employee, former employee, new employee, onboarding
secret, vault: api key, access key, password manager
rotation: renew, change password, change keys, replace keys
active directory: windows domain, company domain, domain admin, ad
ldap: directory server, directory service
domain controller: dc
conditional access: country
remote access, vpn, zero trust: work from home, working from home, home office, remote work, wfh

# Computers and networks
endpoint: pc, laptop, computer, desktop, workstation, machine
server: machine
edr, endpoint: antivirus, anti virus, virus scanner
mobile: phone, smartphone, cellphone, tablet
ios: iphone, ipad
macos: mac, macbook, imac
linux: ubuntu, debian, redhat, centos
iot, firmware: camera, gadget, smart home, appliance, thermostat, tv, router, printer
usb, removable: stick, thumb drive, flash drive, pendrive
wireless, wifi: wlan, hotspot
email: inbox, mailbox, outlook, gmail
web: website, site, webpage, homepage, page, shop, webshop, browser
application: software, program
url: link, web address
domain, dns: web address, domain name, lookup
waf: web firewall, website firewall
network traffic: connection, traffic
packet, pcap: capture, sniff
segmentation: separate, split, divide, wall off, keep apart, zone
rate limiting: throttle, many requests, many calls
tls, certificate: https, padlock
uefi, firmware, boot: bios
boot: start up, starts up
hypervisor, virtual machine: vm, vmware

# Data and rules
data loss prevention, dlp: confidential, leave the company, data leak
sensitive, pii: personal data, personal information, private data, social security, customer data, customer records, confidential
privacy, gdpr: personal data, personal information, eu, european, europe
data subject: right to be forgotten, forget me
pci: credit card, card number, payment
hipaa: hospital, patient, medical, health, clinic, doctor
cmmc: military, defense contractor, army
compliance: law, legal, regulation, regulator, obligation
iso 27001: iso
recovery: restore, bring back, get back, undo
immutable: unchangeable
encryption: cryptography, cipher, scramble, unreadable
cryptography: encryption, cipher
decryption: unlock
integrity, tampering: modified, manipulated, altered, changed files, swapped
attestation, provenance, signing: genuine, origin, came from, trustworthy
sbom: component, ingredient, list of parts
classification: sensitive, label

# Cloud and code
aws: amazon, ec2
s3 bucket: bucket, amazon storage
gcp: google cloud
azure, entra: microsoft cloud, aad
microsoft 365: office 365, office365, o365, m365, exchange, sharepoint
google workspace: gsuite, g suite, google docs, google drive
kubernetes: cluster, eks, aks, gke
docker: container
container: docker
serverless: lambda, cloud function
infrastructure as code, terraform: iac
cicd, pipeline: github actions, gitlab, jenkins, build server, build process
sast, source code: our code, code review, insecure code, programming
secret scanning: keys in code, passwords in code
repository, github: git
llm, ai: chatbot, chat bot, ai bot, chatgpt, gpt, genai, assistant, copilot, language model, machine learning
sql injection: database attack
fuzzing: random input, random data
race condition: simultaneously, twice, same moment
path traversal, directory traversal: other files, any file

# Industry
ics, ot, scada, industrial: factory, plant, machinery, production line, assembly line, pump, valve, robot, turbine, water treatment
plc: machine controller
nerc, grid, energy: electricity, electric, power plant, power company, utility
blockchain, smart contract: ethereum, wallet
physical: door, badge
`;
