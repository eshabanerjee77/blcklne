import { animate, inView, stagger } from "https://cdn.jsdelivr.net/npm/motion@14.14.0/+esm";

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const root = document.documentElement;

if (!reduceMotion) {
  root.classList.add("motion-ready");

  document.querySelectorAll("[data-reveal]").forEach((element) => {
    inView(element, (target) => {
      target.classList.add("is-visible");
      animate(
        target,
        { opacity: [0, 1], y: [20, 0], filter: ["blur(3px)", "blur(0px)"] },
        { duration: 0.72, ease: [0.22, 1, 0.36, 1] }
      );
    }, { amount: 0.12 });
  });

  const heroItems = document.querySelectorAll(".hero-copy > *, .signal-card > *");
  if (heroItems.length) {
    animate(heroItems, { opacity: [0, 1], y: [13, 0] }, {
      duration: 0.62,
      delay: stagger(0.065, { startDelay: 0.12 }),
      ease: [0.22, 1, 0.36, 1]
    });
  }

  const radar = document.querySelector(".signal-card");
  if (radar) {
    const sweep = radar.querySelector(".radar-sweep");
    if (sweep) animate(sweep, { rotate: [0, 360] }, { duration: 14, repeat: Infinity, ease: "linear" });
  }

  document.querySelectorAll("[data-motion-hover]").forEach((element) => {
    const enter = () => animate(element, {
      y: -4,
      scale: 1.008,
      borderColor: "rgba(168,255,131,.42)",
      boxShadow: "0 23px 55px rgba(0,0,0,.34), 0 0 28px rgba(108,255,130,.075)"
    }, { type: "spring", stiffness: 310, damping: 24, mass: 0.8 });
    const leave = () => animate(element, {
      y: 0,
      scale: 1,
      borderColor: "rgba(136,255,153,.18)",
      boxShadow: "0 16px 42px rgba(0,0,0,.26), inset 0 1px rgba(240,255,239,.035)"
    }, { type: "spring", stiffness: 280, damping: 25, mass: 0.85 });
    element.addEventListener("pointerenter", enter, { passive: true });
    element.addEventListener("pointerleave", leave, { passive: true });
    element.addEventListener("focusin", enter);
    element.addEventListener("focusout", leave);
  });

  document.querySelectorAll(".data-row").forEach((row) => {
    row.addEventListener("pointerenter", () => animate(row, { x: 4 }, { type: "spring", stiffness: 340, damping: 26 }));
    row.addEventListener("pointerleave", () => animate(row, { x: 0 }, { type: "spring", stiffness: 340, damping: 26 }));
  });
} else {
  document.querySelectorAll("[data-reveal]").forEach((element) => element.classList.add("is-visible"));
}
