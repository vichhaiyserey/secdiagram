"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const studioPath = resolve(__dirname, "../secdiagram_core/studio_ui/app.js");
const studioSource = readFileSync(studioPath, "utf8");

class Element {
  value = "";
  dataset = {};
  attributes = {};
  listeners = {};
  classList = { toggle() {}, add() {}, remove() {} };
  addEventListener(type, listener) { this.listeners[type] = listener; }
  setAttribute(name, value) { this.attributes[name] = value; }
  replaceChildren(...children) { this.children = children; }
  querySelector() { return null; }
  append() {}
}

function loadStudio(fetch) {
  const elements = new Map();
  function element(selector) {
    if (!elements.has(selector)) elements.set(selector, new Element());
    return elements.get(selector);
  }
  const document = {
    querySelector: element,
    getElementById: (id) => element(`#${id}`),
    createElement: () => new Element(),
    querySelectorAll: (selector) => selector === "#detail-seg button" ? [element("#detail")] : [],
    addEventListener() {},
  };
  const window = {
    addEventListener() {}, clearTimeout() {}, setTimeout() {},
    requestAnimationFrame(callback) { callback(); },
  };
  const context = { document, window, fetch, AbortController, URLSearchParams, URL, Blob, Node: Element };
  runInNewContext(studioSource, context, { filename: studioPath });
  const studio = runInNewContext(
    "({state, hasUnsavedDiagram, setView, bindEvents, loadNodes, loadDiagram, renderSvg, selectInvestigation})",
    context,
  );
  return { ...studio, element, context };
}

function respond(value) {
  return typeof value === "string" ? new Response(value) : Response.json(value);
}

test("diagram edits compare independently of insertion order", () => {
  const studio = loadStudio();
  studio.state.overrides = { renames: { z: "Z", a: "A" }, hidden: ["node2", "node1"] };
  studio.state.edits = { renames: { a: "A", z: "Z" }, hidden: new Set(["node1", "node2"]) };
  assert.equal(studio.hasUnsavedDiagram(), false);
  studio.state.edits.hidden.add("node3");
  assert.equal(studio.hasUnsavedDiagram(), true);
});

test("node, diagram and SVG requests discard superseded responses", async () => {
  const requests = [];
  const studio = loadStudio((path, options) => new Promise((finish) => {
    requests.push({ path, signal: options.signal, finish });
  }));
  const firstNodes = studio.loadNodes({ force: true });
  const nextNodes = studio.loadNodes({ force: true });
  assert.equal(requests[0].signal.aborted, true);
  requests[1].finish(respond({ nodes: [], total: 7 }));
  await nextNodes;
  requests[0].finish(respond({ nodes: [], total: 1 }));
  await firstNodes;
  assert.equal(studio.state.nodeTotal, 7);

  const firstDiagram = studio.loadDiagram();
  const nextDiagram = studio.loadDiagram();
  assert.equal(requests[2].signal.aborted, true);
  requests[3].finish(respond("graph TD"));
  await nextDiagram;
  requests[2].finish(respond("stale graph"));
  await firstDiagram;
  assert.equal(studio.element("#mermaid-source").textContent, "graph TD");

  const firstSvg = studio.renderSvg();
  const nextSvg = studio.renderSvg();
  assert.equal(requests[4].signal.aborted, true);
  requests[5].finish(respond("<svg/>"));
  await nextSvg;
  const currentUrl = studio.state.renderUrl;
  assert.match(currentUrl, /^blob:/);
  requests[4].finish(respond("<svg>stale</svg>"));
  await firstSvg;
  assert.equal(studio.state.renderUrl, currentUrl);
  assert.equal(studio.element("#render-svg").disabled, false);
  URL.revokeObjectURL(currentUrl);
});

test("investigation navigation and diagram controls refresh the relevant requests", async () => {
  const paths = [];
  const studio = loadStudio(async (path) => {
    paths.push(path);
    if (path.includes("architecture.svg")) return respond("<svg/>");
    if (path.includes("investigations?id=")) return respond({ current: false });
    if (path.includes("investigations?")) return respond({ total: 0, items: [] });
    if (path.includes("/nodes?")) return respond({ total: 0, nodes: [] });
    return respond("graph TD");
  });
  studio.context.renderInvestigation = () => {};
  studio.context.DOMParser = class {
    parseFromString() { return { documentElement: { localName: "svg" } }; }
  };
  studio.context.document.importNode = (node) => node;
  studio.bindEvents();
  studio.setView("investigation");
  await studio.selectInvestigation("finding");
  const event = { preventDefault() {}, target: { closest: () => ({ dataset: { component: "app" } }) } };
  for (const [id, type] of [
    ["investigation-search", "submit"], ["investigation-scope", "change"],
    ["investigation-next", "click"], ["investigation-prev", "click"],
    ["investigation-reset-diagram", "click"], ["investigation-diagram", "click"],
  ]) studio.element(`#${id}`).listeners[type](event);
  assert(paths.some((path) => path.includes("offset=30")));
  assert(paths.some((path) => path.includes("component=app")));
  assert(paths.some((path) => path.includes("investigations?id=finding")));
  studio.setView("diagram");
  studio.element("#detail").dataset.detail = "taint";
  studio.element("#detail").listeners.click();
  studio.element("#direction").value = "LR";
  studio.element("#direction").listeners.change();
  studio.element("#theme").value = "dark";
  studio.element("#theme").listeners.change();
  assert(paths.some((path) => path.includes("detail=taint") && path.includes("theme=dark")));
  await new Promise(setImmediate);
});

test("failed and canceled requests leave the current controls usable", async () => {
  let rejectFirst;
  let nodeRequests = 0;
  let finishStaleSvg;
  let renderRequests = 0;
  const studio = loadStudio(async (path) => {
    if (path.includes("/nodes?")) {
      if (++nodeRequests === 1) return new Promise((_, reject) => { rejectFirst = reject; });
      return new Response("node lookup failed", { status: 500 });
    }
    if (++renderRequests === 1) {
      return {
        ok: true,
        text: () => new Promise((finish) => { finishStaleSvg = finish; }),
      };
    }
    return Response.json({ message: "renderer unavailable" }, { status: 503 });
  });
  const staleNodes = studio.loadNodes({ force: true });
  const failedNodes = studio.loadNodes({ force: true });
  rejectFirst(new Error("aborted by newer request"));
  assert.equal(await staleNodes, null);
  assert.match((await failedNodes).message, /node lookup failed/);
  assert.equal(studio.state.nodesLoaded, false);

  const staleSvg = studio.renderSvg();
  await new Promise(setImmediate);
  await studio.renderSvg();
  finishStaleSvg("<svg/>");
  await staleSvg;
  assert.equal(studio.state.renderUrl, null);
  assert.equal(studio.element("#render-svg").disabled, false);
  assert.equal(studio.element("#diagram-status").textContent, "renderer unavailable");
});
