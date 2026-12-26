/* ==========================================================================
   SSANJ Code 3.5.0 — Olive Mountain Motion Controller (zero dependencies)
   GPU-composited scroll parallax, stepped progress rail, IntersectionObserver
   card reveals, frosted header transition, and reduced-motion pause toggle.
   ========================================================================== */
(() => {
  "use strict";

  const prefersReduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let paused = prefersReduced;
  let queued = false;
  const seen = new WeakSet();
  const ongoing = new Set();

  const header = document.querySelector(".site-header");
  const hero = document.querySelector(".hero.om-hero");
  const mountain = document.querySelector(".om-mountain-layer");
  const heroCopy = document.querySelector(".om-hero-copy");
  const woods = document.querySelector(".om-woods");
  const woodsBg = document.querySelector(".om-woods-bg");
  const pillars = Array.from(document.querySelectorAll(".pillar-item"));
  const toggleBtn = document.getElementById("om-motion-toggle");
  const toggleLabel = document.getElementById("om-motion-label");

  const clamp = (v, min = 0, max = 1) => Math.max(min, Math.min(max, v));
  const isVisible = (rect, viewH) => rect.bottom > -40 && rect.top < viewH + 40;

  function draw() {
    queued = false;
    const y = window.scrollY || window.pageYOffset || 0;
    const viewH = window.innerHeight || 800;

    if (header) {
      header.classList.toggle("om-scrolled", y > 18);
    }

    if (paused) return;

    if (hero && mountain) {
      const h = Math.max(hero.offsetHeight, 500);
      const p = clamp(y / h);
      mountain.style.transform = `translate3d(0, ${(p * 11).toFixed(2)}%, 0) scale(${(1 + 0.16 * p).toFixed(4)})`;
      if (heroCopy) {
        heroCopy.style.transform = `translate3d(0, ${(-p * 34).toFixed(1)}px, 0)`;
      }
    }

    if (woods && woodsBg) {
      const rect = woods.getBoundingClientRect();
      if (isVisible(rect, viewH)) {
        const t = clamp((viewH - rect.top) / (viewH + rect.height));
        woodsBg.style.setProperty("--trees", `${((t - 0.5) * 14).toFixed(2)}%`);
      }
    }

    if (pillars.length > 0) {
      for (const el of pillars) {
        const rect = el.getBoundingClientRect();
        const fill = clamp((viewH * 0.78 - rect.top) / Math.max(1, rect.height));
        el.style.setProperty("--step-fill", fill.toFixed(3));
        el.classList.toggle("om-reached", fill >= 0.35);
      }
    }
  }

  function schedule() {
    if (!queued) {
      queued = true;
      window.requestAnimationFrame(draw);
    }
  }

  const revealTargets = Array.from(
    document.querySelectorAll(".pillar-item, .path-card, .benchmark-panel, .benchmark-card, .terminal-card, .table-wrap, .callout")
  );

  const observer =
    "IntersectionObserver" in window
      ? new IntersectionObserver(
          (entries) => {
            for (const entry of entries) {
              if (!entry.isIntersecting) continue;
              const el = entry.target;
              observer.unobserve(el);
              if (seen.has(el)) continue;
              seen.add(el);
              if (paused || !el.animate || entry.boundingClientRect.top < 60) continue;
              const siblings = el.parentElement ? Array.from(el.parentElement.children) : [];
              const idx = Math.max(0, siblings.indexOf(el));
              const delay = Math.min(idx, 5) * 70;
              const anim = el.animate(
                [
                  { opacity: 0.72, transform: "translate3d(0, 18px, 0) scale(0.988)" },
                  { opacity: 1, transform: "translate3d(0, 0, 0) scale(1)" },
                ],
                {
                  duration: 420,
                  delay: Math.min(idx, 3) * 45,
                  easing: "cubic-bezier(0.19, 0.76, 0.23, 1)",
                  fill: "backwards",
                }
              );
              ongoing.add(anim);
              anim.onfinish = () => ongoing.delete(anim);
              anim.oncancel = () => ongoing.delete(anim);
            }
          },
          { rootMargin: "0px 0px -6% 0px", threshold: 0.01 }
        )
      : null;

  function applyMotionState(off) {
    paused = off;
    document.body.classList.toggle("om-paused", off);
    if (toggleBtn) {
      toggleBtn.setAttribute("aria-pressed", String(off));
      toggleBtn.setAttribute("aria-label", off ? "Enable scroll animations" : "Pause scroll animations");
    }
    if (toggleLabel) {
      toggleLabel.textContent = off ? "Enable motion" : "Pause motion";
    }
    if (off) {
      for (const anim of ongoing) {
        try { anim.cancel(); } catch {}
      }
      ongoing.clear();
      if (mountain) mountain.style.transform = "";
      if (heroCopy) heroCopy.style.transform = "";
      if (woodsBg) woodsBg.style.removeProperty("--trees");
      for (const el of pillars) {
        el.style.setProperty("--step-fill", "1");
        el.classList.add("om-reached");
      }
    } else {
      schedule();
    }
  }

  if (observer) {
    for (const el of revealTargets) {
      el.classList.add("om-reveal");
      observer.observe(el);
    }
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => applyMotionState(!paused));
  }

  window.addEventListener("scroll", schedule, { passive: true });
  window.addEventListener("resize", schedule, { passive: true });
  applyMotionState(paused);
  draw();
})();
