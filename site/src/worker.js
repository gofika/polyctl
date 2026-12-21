// Answers the addresses that have no file, with the 404 page and without
// caching. _headers gives everything under /assets/ a year, missing files
// included, and for some seconds after a deploy a new page can reach a part of
// Cloudflare that still has the old files: that browser would do without the
// stylesheet for a year.
export default {
  async fetch(request, env) {
    const file = await env.ASSETS.fetch(request);
    if (file.status !== 404) return file;
    const page = await env.ASSETS.fetch(new URL("/404", request.url));
    const missing = new Response(page.body, { status: 404, headers: page.headers });
    missing.headers.set("Cache-Control", "no-store");
    return missing;
  },
};
