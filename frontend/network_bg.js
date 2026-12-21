/**
 * Lightweight animated digital-network background canvas for SafeLink AI.
 * Strictly honors prefers-reduced-motion, pauses when tab is hidden,
 * and uses zero external libraries or unsafe DOM APIs.
 */
(function () {
  "use strict";

  function initCyberNetwork() {
    const canvas = document.getElementById("cyber-network-canvas");
    if (!canvas) return;
    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let width = 0;
    let height = 0;
    let nodes = [];
    let rafId = null;

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const targetCount = width < 768 ? 16 : 34;
      if (nodes.length !== targetCount) {
        const colors = ["#00D9FF", "#367BFF", "#8857FF", "#18D99A"];
        nodes = [];
        for (let i = 0; i < targetCount; i++) {
          nodes.push({
            x: Math.random() * width,
            y: Math.random() * height,
            vx: (Math.random() - 0.5) * 0.28,
            vy: (Math.random() - 0.5) * 0.28,
            r: 1.4 + Math.random() * 1.8,
            color: colors[i % colors.length],
          });
        }
      }
    }

    function step() {
      if (document.hidden) {
        rafId = window.requestAnimationFrame(step);
        return;
      }

      const isLight = document.documentElement.getAttribute("data-theme") === "light";
      ctx.clearRect(0, 0, width, height);

      const maxDist = width < 768 ? 115 : 155;
      const lineAlpha = isLight ? 0.08 : 0.14;
      const dotAlpha = isLight ? 0.22 : 0.48;

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < -10) a.x = width + 10;
        if (a.x > width + 10) a.x = -10;
        if (a.y < -10) a.y = height + 10;
        if (a.y > height + 10) a.y = -10;

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * lineAlpha;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = isLight
              ? "rgba(54, 123, 255, " + alpha.toFixed(3) + ")"
              : "rgba(0, 217, 255, " + alpha.toFixed(3) + ")";
            ctx.lineWidth = 0.85;
            ctx.stroke();
          }
        }
      }

      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        ctx.save();
        ctx.globalAlpha = dotAlpha;
        ctx.fillStyle = n.color;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      rafId = window.requestAnimationFrame(step);
    }

    let resizeTimer = null;
    window.addEventListener("resize", function () {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(resize, 160);
    });

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && rafId === null) {
        rafId = window.requestAnimationFrame(step);
      }
    });

    resize();
    rafId = window.requestAnimationFrame(step);
  }

  document.addEventListener("DOMContentLoaded", initCyberNetwork);
})();
