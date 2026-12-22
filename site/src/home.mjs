// The home page: what the tool is, shown on a board of accounts that five examples light up.
import { answer, board, DEMOS } from "./demos.mjs";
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

function coverage(t) {
  const columns = ["AWS", "Google Cloud", t.aliyun, "Cloudflare", t.cover_registrars];
  const rows = [
    [t.cover_dns, "Route 53", "Cloud DNS", t.aliyun_dns, t.cell_hosted, t.cell_hosted],
    [t.cover_domains, t.cell_registrar_ns, "", t.cell_registrar_ns, "", t.cell_registrar_full],
    [t.cover_servers, "EC2", "Compute Engine", "ECS", "", ""],
    [t.cover_firewalls, t.cell_sg, t.cell_fw, t.cell_sg, "", ""],
    [t.cover_lb, "ELB v2", "Cloud Load Balancing", "ALB", "", ""],
    [t.cover_certs, "ACM", t.cover_certs_gcp, "CAS", "", ""],
    [t.cover_disks, "EBS", "Persistent Disk", "", "", ""],
    [t.cover_ips, "", t.cover_ips_gcp, "EIP", "", ""],
    [t.cover_db, "RDS", "", "", "", ""],
    [t.cover_cdn, "CloudFront", "", "", t.cell_cf_cdn, ""],
  ];
  return `<section class="cover" aria-labelledby="cover">
<h2 id="cover">${heading(t.cover_h2)}</h2>
<p class="lead">${prose(t.cover_lead)}</p>
<div class="scroll" role="group" aria-labelledby="cover" tabindex="0">
<table>
<thead><tr><th scope="col">${esc(t.cover_resource)}</th>${columns.map((c) => `<th scope="col">${esc(c)}</th>`).join("")}</tr></thead>
<tbody>
${rows.map(([name, ...cells]) => `<tr><th scope="row">${esc(name)}</th>${cells.map((c) => (c ? `<td>${esc(c)}</td>` : `<td class="none"><span class="hidden">${esc(t.cover_none)}</span></td>`)).join("")}</tr>`).join("\n")}
</tbody>
</table>
</div>
</section>`;
}

// The same record written with the AWS CLI and with polyctl.
const ROUTE53 = `aws route53 list-hosted-zones-by-name --dns-name example.com
aws route53 change-resource-record-sets \\
  --hosted-zone-id Z08412763KX5T2QWJ9NB \\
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
  return `<section class="beside" aria-labelledby="safe">
<h2 id="safe">${heading(t.safe_h2)}</h2>
<div>
${[1, 2, 3].map((i) => `<p>${prose(t[`safe_${i}`])}</p>`).join("\n")}
</div>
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
${coverage(t)}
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
