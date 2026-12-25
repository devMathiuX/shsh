"use strict";

// Replays a recording of the real program. Each frame lists the rows that changed.
const demo = document.querySelector(".demo");
const button = demo.querySelector(".replay");
const lines = [...demo.querySelectorAll(".term")].map((term) => [...term.children]);

function paint(line, runs) {
  line.replaceChildren(
    ...runs.map(([text, style]) => {
      if (!style) return text;
      const run = document.createElement(style.includes("b") ? "b" : "span");
      run.className = style;
      run.textContent = text;
      return run;
    }),
    "\n",
  );
}

async function loadDemo() {
  const response = await fetch(demo.dataset.src);
  if (!response.ok) return;
  const { rows, frames, end } = await response.json();
  let next = 0;
  let clock = 0;
  let last = 0;
  let playing = false;

  function step(now) {
    if (!playing) return;
    clock += Math.min(now - last, 100);
    last = now;
    while (next < frames.length && frames[next][0] <= clock) {
      for (const [who, y, row] of frames[next][1]) paint(lines[who][y], rows[row]);
      next += 1;
    }
    if (clock >= end) set(false);
    else requestAnimationFrame(step);
  }

  function set(play) {
    playing = play;
    if (play) {
      if (clock >= end) clock = next = 0;
      last = performance.now();
      requestAnimationFrame(step);
    }
    const { pause, resume, again } = button.dataset;
    button.textContent = play ? pause : clock >= end ? again : resume;
  }

  button.hidden = false;
  button.addEventListener("click", () => set(!playing));
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
    clock = end;
    set(false);
  } else {
    set(true);
  }
}
loadDemo().catch(() => {});

// Encrypts the example in this page. It illustrates the idea; Shsh itself uses Olm.
const field = document.querySelector("#message");
const cipher = document.querySelector(".cipher");
const received = document.querySelector("#received");
let key;
let turn = 0;

async function seal() {
  const mine = ++turn;
  received.textContent = field.value;
  if (!globalThis.crypto?.subtle) return;
  key ??= crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const padded = new Uint8Array(256);
  new TextEncoder().encodeInto(field.value, padded);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await key, padded));
  if (mine === turn) cipher.textContent = btoa(String.fromCharCode(...sealed));
}
field.addEventListener("input", seal);
seal();

// Install tabs. Without JavaScript all the systems stay visible.
const tabs = [...document.querySelectorAll('[role="tab"]')];
const panels = tabs.map((tab) => document.getElementById(tab.getAttribute("aria-controls")));

function choose(index, focus) {
  tabs.forEach((tab, i) => {
    tab.setAttribute("aria-selected", String(i === index));
    tab.tabIndex = i === index ? 0 : -1;
    panels[i].hidden = i !== index;
  });
  if (focus) tabs[index].focus();
}
tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => choose(i));
  tab.addEventListener("keydown", (event) => {
    const move = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (move) choose((i + move + tabs.length) % tabs.length, true);
  });
});
if (tabs.length) {
  document.querySelector(".tabs").hidden = false;
  const system = navigator.userAgentData?.platform ?? navigator.platform ?? "";
  choose(/win/i.test(system) ? 2 : /mac/i.test(system) ? 1 : 0);
}

for (const copy of document.querySelectorAll(".copy")) {
  const label = copy.textContent;
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    const pre = copy.parentElement.querySelector("pre");
    try {
      await navigator.clipboard.writeText(pre.textContent.trim() + "\n");
      copy.textContent = copy.dataset.done;
    } catch {
      getSelection().selectAllChildren(pre);
      copy.textContent = copy.dataset.failed;
    }
    setTimeout(() => (copy.textContent = label), 2500);
  });
}
