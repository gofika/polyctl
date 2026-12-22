// The home page: what the tool is, shown on a board of accounts that five examples light up.
import { answer, board, CHOICE, DEMOS, DRY_RUN, PLATFORMS, question } from "./demos.mjs";
import { command, esc, heading, page, prose } from "./html.mjs";

function demos(t) {
  return `<section class="switchboard" data-demos aria-label="${esc(t.demo_label)}">
${board(t, DEMOS[0])}
<div class="questions" role="tablist" aria-label="${esc(t.demo_label)}" aria-orientation="vertical">
${DEMOS.map((d, i) => `<button type="button" role="tab" id="ask-${d.key}" data-panel="answer-${d.key}" aria-selected="${i === 0}"${i ? ' tabindex="-1"' : ""} data-hits="${d.hits.join(" ")}">${esc(t[`demo_${d.key}`])}</button>`).join("\n")}
</div>
<div class="terminal">
${DEMOS.map(
  (d, i) => `<div class="answer" role="tabpanel" id="answer-${d.key}" aria-labelledby="ask-${d.key}" tabindex="0"${i ? " inert" : ""}>
${answer(d)}
</div>`,
).join("\n")}
</div>
<p class="aside">${prose(t.demo_note)}</p>
</section>`;
}

function install(t) {
  const ways = [
    ["brew", t.install_brew, "brew install --cask gofika/tap/polyctl"],
    ["sh", t.install_sh, "curl -fsSL https://polyctl.top/install.sh | sh"],
    ["scoop", t.install_scoop, "scoop bucket add gofika https://github.com/gofika/scoop-bucket; scoop install polyctl"],
    ["ps", t.install_ps, "irm https://polyctl.top/install.ps1 | iex"],
  ];
  return `<div class="install" id="install" data-tabs>
<div class="tabs" role="tablist" aria-label="${esc(t.install_label)}">
${ways.map(([id, name], i) => `<button type="button" role="tab" id="way-${id}" data-panel="with-${id}" aria-selected="${i === 0}"${i ? ' tabindex="-1"' : ""}>${esc(name)}</button>`).join("\n")}
</div>
${ways.map(([id, , text], i) => `<div role="tabpanel" id="with-${id}" aria-labelledby="way-${id}"${i ? " hidden" : ""}>${command(t, `install-${id}`, text)}</div>`).join("\n")}
<p class="aside">${prose(t.install_note)}</p>
</div>`;
}

// The kinds of work, each with a command and the platforms that have it. The
// first four are the same command on all of them.
const WORK = [
  ["find", "polyctl find 203.0.113.10"],
  ["dns", "polyctl dns ensure example.com api A 203.0.113.10"],
  ["cert", "polyctl cert ensure example.com"],
  ["ns", "polyctl domain ns set example.com ns1.example.net ns2.example.net", "aws", "aliyun", "namecom", "godaddy", "spaceship"],
  ["server", "polyctl aws ec2 instance create web-1", "aws", "gcp", "aliyun"],
  ["lb", "polyctl gcp compute load-balancer ensure web-1 --protocol http", "aws", "gcp", "aliyun"],
  ["snapshot", "polyctl gcp compute snapshot create --disk web-1", "aws", "gcp"],
  ["cdn", "polyctl cf cache purge example.com --everything", "cf", "aws"],
];
const PLUG = '<svg class="plug" viewBox="0 0 304 348"><path d="M152 16.500 288 95.200v157.600L152 331.500 16 252.800V95.200z"/></svg>';

function coverage(t, bare) {
  const names = PLATFORMS.map(([id, name]) => [id, name || t[id]]);
  const comma = /^(zh|ja)/.test(t.lang) ? "、" : ", ";
  // The plugs are for the eye: the names of the platforms are beside each command, and all a phone shows.
  return `<section class="cover" aria-labelledby="cover">
<h2 id="cover">${heading(t.cover_h2)}</h2>
<p class="lead">${prose(t.cover_lead)}</p>
<div class="work head" aria-hidden="true"><span></span>${names.map(([, name]) => `<span>${esc(name)}</span>`).join("")}</div>
<ul>
${WORK.map(([key, text, ...only]) => {
  const has = names.filter(([id]) => !only.length || only.includes(id));
  return `<li class="work"><div><h3>${esc(t[`do_${key}`])}</h3>
<p><code>${esc(text).replace(/\S*-\S*/g, '<span class="whole">$&</span>')}</code></p>
<p class="on">${esc(only.length ? has.map(([, name]) => name).join(comma) : t.cover_all)}</p></div>${names.map((name) => `<span aria-hidden="true">${has.includes(name) ? PLUG : '<span class="vacant"></span>'}</span>`).join("")}</li>`;
}).join("\n")}
</ul>
<p class="more">${prose(t.cover_more)} <a href="${bare ? "/" : `/${t.code}/`}docs/commands/#what-each-platform-has">${esc(t.cover_link)}</a></p>
</section>`;
}

// The same record written with the AWS CLI and with polyctl.
const ROUTE53 = `aws route53 list-hosted-zones-by-name --dns-name example.com
aws route53 change-resource-record-sets \\
  --hosted-zone-id Z03761825LD9V6CTRF2MW \\
  --change-batch '{"Changes":[{"Action":"UPSERT",
    "ResourceRecordSet":{"Name":"api.example.com",
    "Type":"A","TTL":300,
    "ResourceRecords":[{"Value":"203.0.113.10"}]}}]}\'`;

function why(t) {
  return `<section class="why" aria-labelledby="why">
<h2 id="why">${heading(t.why_h2)}</h2>
<p>${prose(t.why_1)}</p>
<div class="versus">
<figure><figcaption id="with-aws">${esc(t.why_aws)}</figcaption><pre tabindex="0" role="group" aria-labelledby="with-aws">${esc(ROUTE53)}</pre></figure>
<figure class="short"><figcaption id="with-polyctl">${esc(t.why_polyctl)}</figcaption><pre tabindex="0" role="group" aria-labelledby="with-polyctl">polyctl dns ensure example.com api A 203.0.113.10</pre></figure>
</div>
<div class="rest"><p>${prose(t.why_2)}</p>
<p>${prose(t.why_3)}</p></div>
</section>`;
}

function safety(t) {
  const terminal = (label, html) => `<div class="terminal"><div class="answer" role="group" aria-labelledby="${label}" tabindex="0">${html}</div></div>`;
  return `<section class="safe" aria-labelledby="safe">
<h2 id="safe">${heading(t.safe_h2)}</h2>
<div class="pair"><div><h3 id="safe-look">${heading(t.safe_look)}</h3><p>${prose(t.safe_1)}</p></div>
${terminal("safe-look", answer(DRY_RUN).replace("would update", "<em>$&</em>"))}</div>
<div class="pair"><div><h3 id="safe-choose">${heading(t.safe_choose)}</h3><p>${prose(t.safe_2)}</p></div>
${terminal("safe-choose", question(CHOICE))}</div>
<p>${prose(t.safe_3)}</p>
</section>`;
}

function automation(t) {
  return `<section class="beside" aria-labelledby="auto">
<h2 id="auto">${heading(t.auto_h2)}</h2>
<div>
<p>${prose(t.auto_1)}</p>
<p>${prose(t.auto_2)}</p>
${command(t, "for-agents", t.auto_text)}
</div>
</section>`;
}

function start(t, bare) {
  const steps = ["polyctl auth login cf", "polyctl sync", "polyctl dns ensure example.com www A 203.0.113.10 --dry-run"];
  return `<section class="start" aria-labelledby="start">
<div>
<h2 id="start">${heading(t.start_h2)}</h2>
<ol>
${steps.map((text, i) => `<li><p>${prose(t[`start_${i + 1}`])}</p>${command(t, `step-${i + 1}`, text)}</li>`).join("\n")}
</ol>
<p><a class="button" href="${bare ? "/" : `/${t.code}/`}docs/">${esc(t.start_more)}</a></p>
</div>
</section>`;
}

export function home(t, all, bare) {
  return page({
    texts: t,
    all,
    path: "",
    bare,
    title: t.home_title,
    description: t.home_description,
    className: "home",
    scripts: ["copy.js", "home.js"],
    body: `<main id="main">
<div class="hero">
<div class="intro">
<h1>${heading(t.h1)}</h1>
<div>
<p class="lead">${prose(t.lead)}</p>
${install(t)}
</div>
</div>
${demos(t)}
</div>
${coverage(t, bare)}
${why(t)}
${safety(t)}
${automation(t)}
${start(t, bare)}
</main>`,
  });
}

export function privacy(t, all, bare) {
  const parts = ["keep", "net", "cf", "site", "contact"];
  return page({
    texts: t,
    all,
    path: "privacy/",
    bare,
    title: t.privacy_title,
    description: t.privacy_description,
    className: "text",
    body: `<main id="main" class="prose">
<h1>${esc(t.privacy_h1)}</h1>
<p class="lead">${prose(t.privacy_lead)}</p>
${parts.map((k) => `<h2>${esc(t[`privacy_${k}_h2`])}</h2>\n<p>${k === "contact" ? `<a href="https://github.com/gofika/polyctl/issues">${esc(t.privacy_contact)}</a>` : prose(t[`privacy_${k}`])}</p>`).join("\n")}
</main>`,
  });
}

export function missing(t, all) {
  return page({
    texts: t,
    all,
    address: "/404",
    title: t.missing_title,
    description: t.missing_text,
    className: "text",
    index: false,
    body: `<main id="main" class="prose">
<h1>${esc(t.missing_h1)}</h1>
<p class="lead">${prose(t.missing_text)}</p>
<p><a class="button" href="/docs/">${esc(t.foot_docs)}</a></p>
</main>`,
  });
}
