// The example commands with what polyctl prints for them, in the form the
// commands print it, and the board of example accounts. The home page plays
// them; pictures.mjs draws the pictures of README.md from them.
import { esc } from "./html.mjs";

export const PLATFORMS = [
  ["cf", "Cloudflare"],
  ["aws", "AWS"],
  ["gcp", "Google Cloud"],
  ["aliyun", ""], // Named in the language of the page.
  ["namecom", "name.com"],
  ["godaddy", "GoDaddy"],
  ["spaceship", "Spaceship"],
];

// The example accounts: a profile holds one account per platform.
const PROFILES = {
  default: ["cf", "aws", "gcp", "namecom"],
  acme: ["cf", "aws", "spaceship"],
  studio: ["gcp", "aliyun", "godaddy"],
};

export const DEMOS = [
  {
    key: "list",
    hits: ["default/aws", "default/namecom", "acme/cf", "acme/spaceship", "studio/aliyun", "studio/godaddy"],
    command: "polyctl domain list",
    output: `6 entries in the domain index
DOMAIN          KIND    PROFILE  PLATFORM   ACCOUNT           EXPIRES
acme.example    domain  acme     spaceship  key 7qf2kd9x      2027-08-14
example.com     zone    acme     cf         Acme              -
example.net     zone    default  aws        123456789012      -
example.org     zone    studio   aliyun     1234567890123456  -
home.example    domain  default  namecom    example-user      2027-03-02
studio.example  domain  studio   godaddy    token 1a2b3c4d    2028-11-30`,
  },
  {
    key: "find",
    hits: ["studio/gcp"],
    command: "polyctl find 203.0.113.10",
    output: `PLATFORM  PROFILE  ACCOUNT      TYPE      NAME   REGION/ZONE   INTERNAL    EXTERNAL      STATE    NETWORK
gcp       studio   studio-prod  instance  web-1  asia-east1-a  10.140.0.5  203.0.113.10  RUNNING  default
matched 1 resource (local inventory, synced 4m ago)`,
  },
  {
    key: "ensure",
    hits: ["acme/cf"],
    command: "polyctl dns ensure example.com api A 203.0.113.10",
    output: `zone example.com via cf/acme, account Acme
RESOURCE          ACTION   DETAIL
dns-record/api/A  updated  value 203.0.113.4 -> 203.0.113.10
to go back: polyctl dns ensure example.com api A 203.0.113.4 --platform cf --profile acme`,
  },
  {
    key: "access",
    hits: ["acme/aws"],
    command: "polyctl aws ec2 instance access web-1",
    output: `unchanged 2, created 1, deleted 1 via aws/acme, account 210987654321, region ap-east-1
RESOURCE                                 ACTION     DETAIL
security-group/polyctl-bastion-ssh       unchanged  sg-0a1b2c3d4e5f60718
security-group/polyctl-bastion-ssh/rule  created    tcp:22 from 198.51.100.24/32 (me@laptop)
security-group/polyctl-bastion-ssh/rule  deleted    tcp:22 from 203.0.113.7/32 (me@laptop), replaced
instance/web-1                           unchanged  polyctl-bastion-ssh already attached`,
  },
  {
    key: "cert",
    hits: ["studio/aliyun"],
    command: "polyctl cert ensure example.org",
    output: `zone example.org via aliyun/studio, account 1234567890123456
issuing a certificate for example.org, *.example.org via dns-01...
RESOURCE                  ACTION     DETAIL
acme-account/letsencrypt  unchanged  2417850693
cert/example.org          updated    names=example.org,*.example.org not_after=2027-03-21 days_left=89`,
  },
];

export const demo = (key) => DEMOS.find((d) => d.key === key);

/** The example "ensure" with --dry-run: nothing to go back from. */
export const DRY_RUN = {
  command: `${demo("ensure").command} --dry-run`,
  output: demo("ensure").output.replace(/\nto go back: .*/, "").replace("ACTION ", "ACTION      ").replace("updated ", "would update "),
};

/** The question when two accounts hold a domain. */
export const CHOICE = {
  command: "polyctl dns list lab.example",
  title: 'Ambiguous owner of zone "lab.example"; use which one?',
  options: ["aws/default  account 123456789012  zone  lab.example  id Z05938214HT7M3XPQK6D", "aws/acme     account 210987654321  zone  lab.example  id Z01957382MB6R4YHD1PC"],
};

/** The board: the accounts a command reaches are lit, with a wire down to the terminal. */
export function board(t, demo) {
  const names = Object.keys(PROFILES);
  const lit = new Set(demo.hits);
  // The rows a column is lit from: its wire runs from the socket down to the terminal.
  const from = (platform) => names.findIndex((n) => lit.has(`${n}/${platform}`)) + 1;
  return `<div class="board" role="img" aria-label="${esc(t.board_label)}">
${PLATFORMS.map(([id, name], i) => `<span class="platform c${i + 1}">${esc(name || t[id])}</span><span class="wire c${i + 1}" data-platform="${id}" data-from="${from(id)}"></span>`).join("\n")}
${names
  .map(
    (name, r) => `<span class="profile r${r + 1}">${name}</span>
${PLATFORMS.map(([id], i) =>
  PROFILES[name].includes(id)
    ? `<svg class="socket r${r + 1} c${i + 1}" viewBox="0 0 304 348" data-account="${name}/${id}"${lit.has(`${name}/${id}`) ? " data-lit" : ""}><path class="shell" d="M152 16.500 288 95.200v157.600L152 331.500 16 252.800V95.200z"/><path class="sign" d="m90 117.100 56.900 56.900-56.900 56.900-8.900-8.900 47.500-48-47.500-48z"/><rect class="sign" x="152" y="210" width="78" height="28" rx="5"/></svg>`
    : `<span class="vacant r${r + 1} c${i + 1}"></span>`,
).join("")}`,
  )
  .join("\n")}
</div>`;
}

/** A command line with what it prints below it. */
export const answer = ({ command, output }) => `<p class="line"><span class="prompt" aria-hidden="true">$</span> <code>${esc(command)}</code></p>
<pre>${esc(output)}</pre>`;

/** A question of polyctl on a terminal; the first option is under the cursor. */
export const question = ({ command, title, options }) => `<p class="line"><span class="prompt" aria-hidden="true">$</span> <code>${esc(command)}</code></p>
<pre class="ask"><b>${esc(title)}</b>
${options.map((o, i) => (i ? `  ${esc(o)}` : `<i>&gt;</i> <em>${esc(o)}</em>`)).join("\n")}</pre>`;
