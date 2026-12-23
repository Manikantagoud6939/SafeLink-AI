/**
 * SafeLink AI — Enterprise Global Cyber Threat Map (Google Maps JS API + Advanced Markers)
 * Security: 100% XSS-safe DOM APIs (zero unsafe HTML sinks or dynamic script evaluation).
 * Data Integrity: Live mode shows honest empty state when no verified feed is connected;
 * Demo Mode is explicitly separated and labelled FICTIONAL.
 */
(function () {
  "use strict";

  let mapConfig = null;
  let googleMap = null;
  let advancedMarkers = [];
  let mapsLoadState = "idle"; // idle | loading | ready | unavailable | error
  let mapsErrorReason = "";
  let currentMode = "live"; // live | demo
  let currentIncidents = [];
  let selectedIncidentId = null;
  let lastTelemetry = null;
  let isSyncingLive = false;
  let fallbackViewMode = "map"; // map | list
  let showSetupPopover = false;
  let vecZoom = 1;
  let vecPanX = 0;
  let vecPanY = 0;
  let initialized = false;
  let apiHelper = null;
  let toastFn = null;

  const SVG_NS = "http://www.w3.org/2000/svg";
  const SEV_COLOR = {
    LOW: "#4ADE80",
    MEDIUM: "#FACC15",
    HIGH: "#F87171",
    CRITICAL: "#F87171",
  };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function notify(msg, type) {
    if (toastFn) toastFn(msg, type);
  }
  function requestJson(url) {
    return apiHelper ? apiHelper(url) : fetch(url).then((r) => r.json());
  }

  function buildQueryParams() {
    const params = new URLSearchParams();
    params.set("mode", currentMode);
    const country = ($("tm-search-country")?.value || "").trim();
    const category = $("tm-filter-category")?.value || "all";
    const severity = $("tm-filter-severity")?.value || "all";
    const verified = $("tm-filter-verified")?.value || "all";
    const dateFrom = ($("tm-filter-from")?.value || "").trim();
    const dateTo = ($("tm-filter-to")?.value || "").trim();
    if (country) params.set("country", country);
    if (category && category !== "all") params.set("category", category);
    if (severity && severity !== "all") params.set("severity", severity);
    if (verified && verified !== "all") params.set("verified", verified);
    if (dateFrom) params.set("date_from", dateFrom);
    if (dateTo) params.set("date_to", dateTo);
    return params.toString();
  }

  function loadGoogleMapsScript(apiKey) {
    if (mapsLoadState === "ready" && window.google && window.google.maps) {
      return Promise.resolve();
    }
    if (mapsLoadState === "loading") {
      return new Promise((resolve, reject) => {
        const start = Date.now();
        const check = window.setInterval(() => {
          if (mapsLoadState === "ready") { window.clearInterval(check); resolve(); }
          else if (mapsLoadState === "error" || Date.now() - start > 12000) {
            window.clearInterval(check);
            reject(new Error(mapsErrorReason || "Google Maps load timeout."));
          }
        }, 200);
      });
    }
    mapsLoadState = "loading";
    return new Promise((resolve, reject) => {
      window.gm_authFailure = () => {
        mapsLoadState = "error";
        mapsErrorReason = "Google Maps authentication failed. Verify your browser API key, referrer restrictions, and enabled Maps JavaScript API.";
        renderMapFallback();
        reject(new Error(mapsErrorReason));
      };
      const script = document.createElement("script");
      script.src = `https://maps.googleapis.com/maps/api/js?key=${encodeURIComponent(apiKey)}&v=weekly&libraries=marker`;
      script.async = true;
      script.defer = true;
      script.onload = () => {
        if (window.google && window.google.maps) {
          mapsLoadState = "ready";
          resolve();
        } else {
          mapsLoadState = "error";
          mapsErrorReason = "Google Maps SDK loaded without google.maps object.";
          reject(new Error(mapsErrorReason));
        }
      };
      script.onerror = () => {
        mapsLoadState = "error";
        mapsErrorReason = "Failed to load Google Maps JavaScript API (network blocked, offline, or CSP restriction).";
        reject(new Error(mapsErrorReason));
      };
      document.head.appendChild(script);
    });
  }

  async function initGoogleMapIfConfigured() {
    const mapDiv = $("tm-google-map");
    if (!mapDiv) return;

    if (!mapConfig || !mapConfig.google_maps_configured || !mapConfig.api_key) {
      mapsLoadState = "unavailable";
      mapsErrorReason = "GOOGLE_MAPS_API_KEY is not configured in environment variables.";
      renderMapFallback();
      return;
    }

    showMapLoadingOverlay();
    try {
      await loadGoogleMapsScript(mapConfig.api_key);
      const { Map } = await window.google.maps.importLibrary("maps");
      const { AdvancedMarkerElement } = await window.google.maps.importLibrary("marker");

      if (!googleMap) {
        const opts = {
          center: { lat: 20, lng: 12 },
          zoom: 2,
          minZoom: 1,
          maxZoom: 12,
          mapId: mapConfig.map_id || "DEMO_MAP_ID",
          mapTypeControl: false,
          streetViewControl: false,
          fullscreenControl: true,
        };
        if (window.google.maps.ColorScheme && window.google.maps.ColorScheme.DARK) {
          opts.colorScheme = window.google.maps.ColorScheme.DARK;
        }
        googleMap = new Map(mapDiv, opts);
      }

      const overlay = $("tm-map-overlay");
      if (overlay) overlay.hidden = true;
      renderGoogleMarkers(AdvancedMarkerElement);
    } catch (err) {
      mapsLoadState = "error";
      mapsErrorReason = err.message || "Google Maps unavailable.";
      renderMapFallback();
    }
  }

  function showMapLoadingOverlay() {
    const overlay = $("tm-map-overlay");
    if (!overlay) return;
    overlay.hidden = false;
    overlay.replaceChildren();
    const box = el("div", "tm-fallback-box");
    box.appendChild(el("strong", "", "Loading Google Maps JavaScript API..."));
    box.appendChild(el("p", "card-subtitle mt-10", "Initializing dark monochrome vector world map and Advanced Markers."));
    overlay.appendChild(box);
  }

  function clearGoogleMarkers() {
    advancedMarkers.forEach((m) => { m.map = null; });
    advancedMarkers = [];
  }

  function createMarkerNode(item) {
    const sev = String(item.severity || "LOW").toUpperCase();
    const node = el("div", `tm-marker tm-marker-${sev}`);
    node.setAttribute("role", "button");
    node.setAttribute("tabindex", "0");
    node.setAttribute("aria-label", `${item.category} (${sev}) - ${item.country}`);
    node.title = `${item.incident_id}: ${item.category} [${sev}] — ${item.country}`;
    node.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        selectIncident(item, false);
      }
    });
    return node;
  }

  function renderGoogleMarkers(AdvancedMarkerElement) {
    if (!googleMap || !AdvancedMarkerElement) return;
    clearGoogleMarkers();
    currentIncidents.forEach((item) => {
      const marker = new AdvancedMarkerElement({
        map: googleMap,
        position: { lat: Number(item.lat), lng: Number(item.lng) },
        content: createMarkerNode(item),
        title: `${item.incident_id} • ${item.category} (${item.severity})`,
      });
      marker.addListener("click", () => selectIncident(item, false));
      advancedMarkers.push(marker);
    });
  }

  function svgNode(tag, attrs) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach((k) => n.setAttribute(k, String(attrs[k])));
    return n;
  }

  function applyVecViewBox(svg) {
    const vw = 1000 / vecZoom;
    const vh = 500 / vecZoom;
    const maxX = Math.max(0, 1000 - vw);
    const maxY = Math.max(0, 500 - vh);
    vecPanX = Math.max(0, Math.min(maxX, vecPanX));
    vecPanY = Math.max(0, Math.min(maxY, vecPanY));
    svg.setAttribute("viewBox", `${vecPanX.toFixed(1)} ${vecPanY.toFixed(1)} ${vw.toFixed(1)} ${vh.toFixed(1)}`);
  }

  function zoomVecAt(svg, nextZoom) {
    const clamped = Math.max(1, Math.min(6, nextZoom));
    const oldW = 1000 / vecZoom;
    const oldH = 500 / vecZoom;
    const cx = vecPanX + oldW / 2;
    const cy = vecPanY + oldH / 2;
    vecZoom = clamped;
    vecPanX = cx - (1000 / vecZoom) / 2;
    vecPanY = cy - (500 / vecZoom) / 2;
    applyVecViewBox(svg);
    renderVectorPins(svg);
  }

  function renderVectorPins(svg) {
    const old = svg.querySelector("#tm-vec-pins-layer");
    if (old) old.remove();
    const world = window.SafeLinkWorldMapData;
    if (!world) return;
    const layer = svgNode("g", { id: "tm-vec-pins-layer" });
    const inv = 1 / Math.sqrt(vecZoom);
    const tooltip = $("tm-vec-tooltip");

    currentIncidents.forEach((item) => {
      const pt = world.project(item.lat, item.lng);
      const sev = String(item.severity || "LOW").toUpperCase();
      const color = SEV_COLOR[sev] || "#E5E5E5";
      const isSel = item.incident_id === selectedIncidentId;

      const g = svgNode("g", {
        class: "tm-vec-pin",
        transform: `translate(${pt.x.toFixed(1)}, ${pt.y.toFixed(1)}) scale(${inv.toFixed(3)})`,
        role: "button",
        tabindex: "0",
        "aria-label": `${item.incident_id}: ${item.category} (${sev}) - ${item.country}`,
      });

      if (sev === "CRITICAL") {
        g.appendChild(svgNode("circle", { cx: 0, cy: 0, r: 9, class: "tm-vec-pin-pulse" }));
      }
      if (isSel) {
        g.appendChild(svgNode("circle", { cx: 0, cy: 0, r: 13, fill: "none", stroke: "#FFFFFF", "stroke-width": 1.6, "stroke-dasharray": "3 2" }));
      }

      if (sev === "LOW") {
        g.appendChild(svgNode("circle", { cx: 0, cy: 0, r: 5.5, fill: color, stroke: "#080808", "stroke-width": 1.4 }));
      } else if (sev === "MEDIUM") {
        g.appendChild(svgNode("rect", { x: -5.5, y: -5.5, width: 11, height: 11, rx: 2, fill: color, stroke: "#080808", "stroke-width": 1.4 }));
      } else if (sev === "HIGH") {
        g.appendChild(svgNode("rect", { x: -5.8, y: -5.8, width: 11.6, height: 11.6, rx: 1.2, transform: "rotate(45)", fill: color, stroke: "#FFFFFF", "stroke-width": 1.3 }));
      } else {
        g.appendChild(svgNode("circle", { cx: 0, cy: 0, r: 7.5, fill: "#FFFFFF", stroke: color, "stroke-width": 2.4 }));
      }

      const showTip = (ev) => {
        if (!tooltip) return;
        const stageRect = tooltip.parentElement.getBoundingClientRect();
        const x = Math.min(stageRect.width - 210, Math.max(8, ev.clientX - stageRect.left + 12));
        const y = Math.max(8, ev.clientY - stageRect.top - 36);
        tooltip.hidden = false;
        tooltip.style.left = `${x}px`;
        tooltip.style.top = `${y}px`;
        tooltip.replaceChildren();
        tooltip.appendChild(el("strong", "", `${item.country} [${sev}]`));
        tooltip.appendChild(el("div", "", `${item.category} • ${item.incident_id}`));
      };
      const hideTip = () => { if (tooltip) tooltip.hidden = true; };

      g.addEventListener("pointerenter", showTip);
      g.addEventListener("pointermove", showTip);
      g.addEventListener("pointerleave", hideTip);
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectIncident(item, false);
        renderVectorPins(svg);
      });
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectIncident(item, false);
          renderVectorPins(svg);
        }
      });
      layer.appendChild(g);
    });
    svg.appendChild(layer);
  }

  function buildVectorMapStage() {
    const world = window.SafeLinkWorldMapData;
    const stage = el("div", "tm-vector-stage");
    const svg = svgNode("svg", {
      id: "tm-vector-svg",
      class: "tm-vector-svg",
      role: "img",
      "aria-label": "Interactive dark monochrome world threat map fallback",
    });
    applyVecViewBox(svg);

    if (world) {
      // Lat/lon graticule
      for (let lon = -150; lon <= 150; lon += 30) {
        const p1 = world.project(world.latMax, lon);
        const p2 = world.project(world.latMin, lon);
        svg.appendChild(svgNode("line", { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y, class: lon === 0 ? "tm-vec-equator" : "tm-vec-grid" }));
      }
      for (let lat = -30; lat <= 60; lat += 30) {
        const p1 = world.project(lat, world.lonMin);
        const p2 = world.project(lat, world.lonMax);
        svg.appendChild(svgNode("line", { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y, class: lat === 0 ? "tm-vec-equator" : "tm-vec-grid" }));
      }

      // Landmasses
      const landLayer = svgNode("g", {});
      world.landPolygons.forEach((ring) => {
        const pts = ring.map(([lon, lat]) => {
          const p = world.project(lat, lon);
          return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
        }).join(" ");
        landLayer.appendChild(svgNode("polygon", { points: pts, class: "tm-vec-land" }));
      });
      svg.appendChild(landLayer);

      // Subtle labels
      world.regionLabels.forEach(([label, lon, lat]) => {
        const p = world.project(lat, lon);
        const t = svgNode("text", { x: p.x.toFixed(1), y: p.y.toFixed(1), class: "tm-vec-label" });
        t.textContent = label;
        svg.appendChild(t);
      });
    }

    stage.appendChild(svg);

    const tooltip = el("div", "tm-vec-tooltip");
    tooltip.id = "tm-vec-tooltip";
    tooltip.hidden = true;
    stage.appendChild(tooltip);

    // Drag-to-pan & mouse-wheel zoom
    let dragging = false;
    let lastX = 0;
    let lastY = 0;
    stage.addEventListener("pointerdown", (ev) => {
      if (ev.target.closest && (ev.target.closest(".tm-vec-pin") || ev.target.closest(".tm-zoom-controls"))) return;
      dragging = true;
      lastX = ev.clientX;
      lastY = ev.clientY;
      stage.classList.add("is-dragging");
      stage.setPointerCapture(ev.pointerId);
    });
    stage.addEventListener("pointermove", (ev) => {
      if (!dragging) return;
      const rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const dx = ((ev.clientX - lastX) / rect.width) * (1000 / vecZoom);
      const dy = ((ev.clientY - lastY) / rect.height) * (500 / vecZoom);
      vecPanX -= dx;
      vecPanY -= dy;
      lastX = ev.clientX;
      lastY = ev.clientY;
      applyVecViewBox(svg);
    });
    const endDrag = () => { dragging = false; stage.classList.remove("is-dragging"); };
    stage.addEventListener("pointerup", endDrag);
    stage.addEventListener("pointercancel", endDrag);
    stage.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      zoomVecAt(svg, vecZoom * (ev.deltaY < 0 ? 1.25 : 0.8));
    }, { passive: false });

    // Zoom Controls
    const ctrls = el("div", "tm-zoom-controls");
    const zin = el("button", "tm-zoom-btn", "+");
    zin.type = "button";
    zin.title = "Zoom in";
    zin.setAttribute("aria-label", "Zoom in");
    zin.addEventListener("click", () => zoomVecAt(svg, vecZoom * 1.4));
    const zout = el("button", "tm-zoom-btn", "−");
    zout.type = "button";
    zout.title = "Zoom out";
    zout.setAttribute("aria-label", "Zoom out");
    zout.addEventListener("click", () => zoomVecAt(svg, vecZoom / 1.4));
    const zrst = el("button", "tm-zoom-btn", "↺");
    zrst.type = "button";
    zrst.title = "Reset world view";
    zrst.setAttribute("aria-label", "Reset world view");
    zrst.addEventListener("click", () => { vecZoom = 1; vecPanX = 0; vecPanY = 0; applyVecViewBox(svg); renderVectorPins(svg); });
    ctrls.appendChild(zin);
    ctrls.appendChild(zout);
    ctrls.appendChild(zrst);
    stage.appendChild(ctrls);

    if (!currentIncidents.length) {
      stage.appendChild(
        el(
          "div",
          "tm-empty-chip",
          currentMode === "live"
            ? "No verified threat feed connected (0 live incidents). Click 'Enable Demo Mode' above to plot 14 fictional markers."
            : "No incidents match current filters. Click Reset Filters on the left panel."
        )
      );
    }

    renderVectorPins(svg);
    return stage;
  }

  function renderMapFallback() {
    const overlay = $("tm-map-overlay");
    if (!overlay) return;
    overlay.hidden = false;
    overlay.replaceChildren();

    // Compact top bar inside map stage
    const bar = el("div", "tm-map-bar");
    const pill = el("span", "tm-map-status-pill");
    pill.appendChild(el("span", "tm-map-status-dot"));
    pill.appendChild(
      document.createTextNode(
        mapsLoadState === "error"
          ? "Fallback Vector Map • Google Maps SDK Error"
          : "Fallback Vector Map • No Google Maps API Key"
      )
    );
    bar.appendChild(pill);

    const actions = el("div", "tm-map-bar-actions");
    const mapBtn = el("button", fallbackViewMode === "map" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm", "Map");
    mapBtn.type = "button";
    mapBtn.addEventListener("click", () => { fallbackViewMode = "map"; renderMapFallback(); });

    const listBtn = el("button", fallbackViewMode === "list" ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm", "List");
    listBtn.type = "button";
    listBtn.addEventListener("click", () => { fallbackViewMode = "list"; renderMapFallback(); });

    const setupBtn = el("button", "btn btn-ghost btn-sm", showSetupPopover ? "Hide Setup" : "Connect Google Maps");
    setupBtn.type = "button";
    setupBtn.addEventListener("click", () => { showSetupPopover = !showSetupPopover; renderMapFallback(); });

    actions.appendChild(mapBtn);
    actions.appendChild(listBtn);
    actions.appendChild(setupBtn);
    bar.appendChild(actions);
    overlay.appendChild(bar);

    if (showSetupPopover) {
      const pop = el("div", "tm-setup-popover");
      pop.appendChild(el("strong", "", "Activate Live Google Maps JS API"));
      pop.appendChild(el("span", "card-subtitle", `${mapsErrorReason} Add a free Google Maps Demo Key (no credit card) or restricted production key to .env, then restart:`));
      pop.appendChild(el("code", "", "GOOGLE_MAPS_API_KEY=your_key_here\nGOOGLE_MAPS_MAP_ID=DEMO_MAP_ID"));
      const closePop = el("button", "btn btn-ghost btn-sm", "Close");
      closePop.type = "button";
      closePop.addEventListener("click", () => { showSetupPopover = false; renderMapFallback(); });
      pop.appendChild(closePop);
      overlay.appendChild(pop);
    }

    if (fallbackViewMode === "map" && window.SafeLinkWorldMapData) {
      overlay.appendChild(buildVectorMapStage());
      return;
    }

    // List fallback mode (cards)
    const scroller = el("div", "tm-list-scroll");
    if (!currentIncidents.length) {
      const empty = el("div", "tm-fallback-box");
      empty.appendChild(el("strong", "", currentMode === "live" ? "No Verified Threat Feed Connected" : "No Incidents Match Current Filters"));
      empty.appendChild(
        el(
          "p",
          "card-subtitle mt-10",
          currentMode === "live"
            ? "SafeLink never fabricates live attacks. Click 'Enable Demo Mode' in the toolbar above to preview clearly labelled fictional incidents across 7 categories and 4 severities."
            : "Try resetting filters or broadening your date range / country search."
        )
      );
      scroller.appendChild(empty);
      overlay.appendChild(scroller);
      return;
    }

    const list = el("div", "tm-fallback-list");
    currentIncidents.forEach((item) => {
      const btn = el("button", `tm-incident-tile${item.incident_id === selectedIncidentId ? " selected" : ""}`);
      btn.type = "button";
      const head = el("div", "tm-tile-head");
      head.appendChild(el("strong", "", item.country));
      head.appendChild(el("span", `tm-sev tm-sev-${item.severity}`, item.severity));
      btn.appendChild(head);
      btn.appendChild(el("div", "card-subtitle", `${item.category} • ${item.incident_id}`));
      btn.appendChild(el("div", "card-subtitle", `${item.is_demo ? "[DEMO] " : ""}${item.approx_location}`));
      btn.addEventListener("click", () => selectIncident(item, false));
      list.appendChild(btn);
    });
    scroller.appendChild(list);
    overlay.appendChild(scroller);
  }

  function selectIncident(item, panMap) {
    selectedIncidentId = item ? item.incident_id : null;
    const panel = $("tm-details-body");
    if (panel) {
      panel.replaceChildren();
      if (!item) {
        panel.appendChild(el("p", "card-subtitle", "Select any map marker, fallback tile, or recent report row to inspect threat details."));
      } else {
        const badgeRow = el("div", "tm-btn-row");
        badgeRow.appendChild(el("span", `tm-sev tm-sev-${item.severity}`, item.severity));
        if (item.is_demo) badgeRow.appendChild(el("span", "badge badge-warning", "FICTIONAL DEMO"));
        panel.appendChild(badgeRow);

        const fields = [
          ["Incident ID", item.incident_id],
          ["Country & Approx Location", `${item.country} — ${item.approx_location}`],
          ["Threat Category", item.category],
          ["Severity", item.severity],
          ["Reported Date / Time (UTC)", item.reported_at],
          ["Source of Intelligence", item.source],
          ["Verification Status", String(item.verification_status || "unverified").toUpperCase()],
          ["Description", item.description],
          ["Recommended Safety Action", item.recommended_action],
        ];
        fields.forEach(([k, v]) => {
          const row = el("div", "tm-detail-row");
          row.appendChild(el("small", "", k));
          row.appendChild(el("p", "", v));
          panel.appendChild(row);
        });
        const note = el("p", "card-subtitle", "Attribution note: Approximate country locations or IP geolocation never confirm an attacker's identity or physical location. No victim PII or raw IP is exposed.");
        panel.appendChild(note);
      }
    }

    // Highlight tile selection when fallback is visible
    document.querySelectorAll(".tm-incident-tile").forEach((t) => {
      const txt = t.textContent || "";
      t.classList.toggle("selected", Boolean(selectedIncidentId && txt.includes(selectedIncidentId)));
    });

    const vecSvg = $("tm-vector-svg");
    if (vecSvg) renderVectorPins(vecSvg);

    if (panMap && googleMap && item) {
      googleMap.panTo({ lat: Number(item.lat), lng: Number(item.lng) });
      googleMap.setZoom(4);
    }
  }

  function renderBars(containerId, countsObj) {
    const box = $(containerId);
    if (!box) return;
    box.replaceChildren();
    const entries = Object.entries(countsObj || {});
    const maxVal = Math.max(...entries.map(([, v]) => Number(v) || 0), 1);
    entries.forEach(([k, v]) => {
      const num = Number(v) || 0;
      const row = el("div", "tm-bar-row");
      row.appendChild(el("span", "", k));
      const track = el("div", "tm-bar-track");
      const fill = el("div", "tm-bar-fill");
      fill.style.width = `${Math.round((num / maxVal) * 100)}%`;
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "", String(num)));
      box.appendChild(row);
    });
  }

  function renderCountriesTable(countries) {
    const tbody = $("tm-countries-tbody");
    if (!tbody) return;
    tbody.replaceChildren();
    if (!countries.length) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No country summaries for current mode/filters.");
      td.colSpan = 4;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    countries.forEach((c) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", c.country));
      tr.appendChild(el("td", "", String(c.count)));
      const sevTd = el("td");
      sevTd.appendChild(el("span", `tm-sev tm-sev-${c.max_severity}`, c.max_severity));
      tr.appendChild(sevTd);
      tr.appendChild(el("td", "", c.top_category));
      tbody.appendChild(tr);
    });
  }

  function renderRecentTable(items) {
    const tbody = $("tm-recent-tbody");
    if (!tbody) return;
    tbody.replaceChildren();
    if (!items.length) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No threat reports available in this mode.");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    items.forEach((item) => {
      const tr = el("tr");
      tr.appendChild(el("td", "cell-nowrap", item.incident_id));
      tr.appendChild(el("td", "", item.country));
      tr.appendChild(el("td", "", item.category));
      const sevTd = el("td");
      sevTd.appendChild(el("span", `tm-sev tm-sev-${item.severity}`, item.severity));
      tr.appendChild(sevTd);
      tr.appendChild(el("td", "cell-nowrap", (item.reported_at || "").replace("T", " ").slice(0, 16)));
      tr.setAttribute("tabindex", "0");
      tr.addEventListener("click", () => selectIncident(item, true));
      tr.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectIncident(item, true);
        }
      });
      tbody.appendChild(tr);
    });
  }

  function renderFeedStrip(telemetry) {
    const strip = $("tm-feed-strip");
    if (!strip) return;
    strip.replaceChildren();
    const feeds = (telemetry && telemetry.feeds) || [];
    if (!feeds.length) {
      const chip = el("span", "tm-feed-chip");
      chip.appendChild(el("span", "tm-feed-chip-dot"));
      chip.appendChild(document.createTextNode("Live Feeds Not Synced — Click 'Sync Live Feeds' to fetch CISA KEV + Feodo Tracker"));
      strip.appendChild(chip);
      return;
    }
    feeds.forEach((f) => {
      const cls = f.status === "live" ? "tm-feed-chip is-live" : "tm-feed-chip is-error";
      const chip = el("span", cls);
      chip.appendChild(el("span", "tm-feed-chip-dot"));
      const ver = f.version ? ` v${f.version}` : "";
      const txt = f.status === "live"
        ? `${f.name}${ver}: ${Number(f.count || 0).toLocaleString()} live records`
        : `${f.name}: unavailable (${f.note || "error"})`;
      chip.appendChild(document.createTextNode(txt));
      strip.appendChild(chip);
    });
  }

  function renderRankList(containerId, rows, labelKey) {
    const box = $(containerId);
    if (!box) return;
    box.replaceChildren();
    if (!rows || !rows.length) {
      box.appendChild(el("p", "card-subtitle", "No live telemetry yet. Click 'Sync Live Feeds' above."));
      return;
    }
    rows.slice(0, 7).forEach((r, idx) => {
      const row = el("div", "tm-rank-row");
      row.appendChild(el("span", "tm-rank-name", `${idx + 1}. ${r[labelKey] || "Unknown"}`));
      row.appendChild(el("span", "tm-rank-badge", Number(r.count || 0).toLocaleString()));
      box.appendChild(row);
    });
  }

  function renderTimelineChart(telemetry) {
    const wrap = $("tm-timeline-wrap");
    const totalBadge = $("tm-timeline-total");
    const sub = $("tm-timeline-sub");
    if (!wrap) return;
    wrap.replaceChildren();
    const series = (telemetry && telemetry.timeline) || [];
    const total = (telemetry && telemetry.recorded_events) || 0;
    if (totalBadge) totalBadge.textContent = `${Number(total).toLocaleString()} events`;
    if (sub && telemetry && telemetry.last_synced) {
      sub.textContent = `Real CISA KEV + Feodo Tracker yearly distribution • Synced ${telemetry.last_synced}`;
    }
    if (!series.length) {
      wrap.appendChild(el("p", "card-subtitle", "Click 'Sync Live Feeds' to load the real multi-year CISA KEV exploitation timeline."));
      return;
    }

    const W = 860, H = 190, PL = 46, PR = 20, PT = 16, PB = 28;
    const iw = W - PL - PR;
    const ih = H - PT - PB;
    const maxVal = Math.max(...series.map((s) => Number(s.count) || 0), 1);
    const svg = svgNode("svg", { viewBox: `0 0 ${W} ${H}`, class: "tm-timeline-svg", role: "img", "aria-label": "Yearly threat event timeline" });

    const defs = svgNode("defs", {});
    const grad = svgNode("linearGradient", { id: "tmTlGrad", x1: "0", y1: "0", x2: "0", y2: "1" });
    grad.appendChild(svgNode("stop", { offset: "0%", "stop-color": "#E5E5E5", "stop-opacity": "0.35" }));
    grad.appendChild(svgNode("stop", { offset: "100%", "stop-color": "#E5E5E5", "stop-opacity": "0.02" }));
    defs.appendChild(grad);
    svg.appendChild(defs);

    // Y gridlines
    for (let i = 0; i <= 4; i++) {
      const val = Math.round((maxVal * i) / 4);
      const y = PT + ih - (ih * i) / 4;
      svg.appendChild(svgNode("line", { x1: PL, y1: y.toFixed(1), x2: W - PR, y2: y.toFixed(1), class: "tm-tl-grid" }));
      const lbl = svgNode("text", { x: PL - 8, y: (y + 3).toFixed(1), class: "tm-tl-axis", "text-anchor": "end" });
      lbl.textContent = String(val);
      svg.appendChild(lbl);
    }

    const pts = series.map((s, idx) => {
      const x = series.length === 1 ? PL + iw / 2 : PL + (idx / (series.length - 1)) * iw;
      const y = PT + ih - ((Number(s.count) || 0) / maxVal) * ih;
      return { x, y, year: s.year, count: s.count };
    });

    const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
    const areaPath = `${linePath} L${pts[pts.length - 1].x.toFixed(1)},${(PT + ih).toFixed(1)} L${pts[0].x.toFixed(1)},${(PT + ih).toFixed(1)} Z`;
    svg.appendChild(svgNode("path", { d: areaPath, class: "tm-tl-area" }));
    svg.appendChild(svgNode("path", { d: linePath, class: "tm-tl-line" }));

    pts.forEach((p) => {
      const dot = svgNode("circle", { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: 3.6, class: "tm-tl-dot" });
      const title = svgNode("title", {});
      title.textContent = `${p.year}: ${p.count} advisories`;
      dot.appendChild(title);
      svg.appendChild(dot);

      const xLbl = svgNode("text", { x: p.x.toFixed(1), y: H - 8, class: "tm-tl-axis", "text-anchor": "middle" });
      xLbl.textContent = String(p.year);
      svg.appendChild(xLbl);
    });

    wrap.appendChild(svg);
  }

  function applyTelemetry(telemetry) {
    lastTelemetry = telemetry || null;
    renderFeedStrip(telemetry);
    renderTimelineChart(telemetry);
    renderRankList("tm-top-vendors", telemetry ? telemetry.top_vendors : [], "name");
    renderRankList("tm-top-regions", telemetry ? telemetry.top_countries : [], "country");
    renderRankList("tm-top-cats", telemetry ? telemetry.top_categories : [], "category");
  }

  async function syncLiveFeeds() {
    if (isSyncingLive) return;
    isSyncingLive = true;
    const btn = $("tm-sync-live-btn");
    if (btn) { btn.disabled = true; btn.textContent = "Syncing..."; }
    try {
      const res = await fetch("/api/threat-map/sync?force=true", { method: "POST" });
      if (!res.ok) throw new Error(`Sync failed (${res.status})`);
      const telemetry = await res.json();
      applyTelemetry(telemetry);
      if (telemetry.live_feed_connected) {
        currentMode = "live";
        selectedIncidentId = null;
        notify(`Synced ${Number(telemetry.recorded_events || 0).toLocaleString()} real threat advisories from CISA KEV & Feodo Tracker.`, "success");
        await refreshAll();
      } else {
        notify("Could not reach public threat feeds (offline or blocked).", "error");
      }
    } catch (err) {
      notify(err.message || "Live feed sync failed.", "error");
    } finally {
      isSyncingLive = false;
      if (btn) { btn.disabled = false; btn.textContent = "Sync Live Feeds"; }
    }
  }

  async function refreshAll() {
    const qs = buildQueryParams();
    try {
      if (!mapConfig) mapConfig = await requestJson("/api/threat-map/config");
      const [mapData, summary, countries, recent, telemetry] = await Promise.all([
        requestJson(`/api/threat-map?${qs}`),
        requestJson(`/api/threat-map/summary?${qs}`),
        requestJson(`/api/threat-map/countries?${qs}`),
        requestJson(`/api/threat-map/recent?mode=${encodeURIComponent(currentMode)}&limit=10`),
        requestJson("/api/threat-map/telemetry"),
      ]);
      currentIncidents = mapData.items || [];
      applyTelemetry(telemetry);

      // Mode Banner
      const banner = $("tm-mode-banner");
      if (banner) {
        banner.className = `tm-mode-banner ${currentMode === "demo" ? "is-demo" : (currentIncidents.length ? "" : "is-empty")}`;
        banner.textContent = mapData.disclaimer || "";
      }

      // KPIs (in Live Mode with synced telemetry, show real total catalog events)
      const useTelem = currentMode === "live" && lastTelemetry && lastTelemetry.live_feed_connected;
      const setKpi = (id, label, val) => {
        const elNode = $(id);
        if (!elNode) return;
        elNode.textContent = String(val);
        const lbl = elNode.parentElement ? elNode.parentElement.querySelector("small") : null;
        if (lbl) lbl.textContent = label;
      };
      setKpi("tm-kpi-total", useTelem ? "Recorded Events (Live)" : "Total Threat Reports", useTelem ? Number(lastTelemetry.recorded_events || 0).toLocaleString() : (summary.total_reports ?? 0));
      setKpi("tm-kpi-high", useTelem ? "Ransomware-Linked" : "High / Critical", useTelem ? Number(lastTelemetry.ransomware_linked || 0).toLocaleString() : ((summary.by_severity?.HIGH || 0) + (summary.by_severity?.CRITICAL || 0)));
      setKpi("tm-kpi-verified", useTelem ? "Active Vendors" : "Verified Reports", useTelem ? Number(lastTelemetry.active_vendors || 0).toLocaleString() : (summary.verified_count ?? 0));
      setKpi("tm-kpi-countries", useTelem ? "Mapped HQ Regions" : "Countries Covered", useTelem ? Number(lastTelemetry.countries_represented || 0).toLocaleString() : (summary.countries_count ?? 0));
      setKpi("tm-kpi-feed", "Feed Status", currentMode === "demo" ? "DEMO" : (mapData.live_feed_connected ? "LIVE" : "NONE"));
      if ($("tm-last-refresh")) $("tm-last-refresh").textContent = `Last refreshed: ${mapData.last_refreshed || "—"}`;

      // Toggle button label
      const modeBtn = $("tm-mode-toggle-btn");
      if (modeBtn) modeBtn.textContent = currentMode === "demo" ? "Switch to Live Mode" : "Enable Demo Mode";

      renderBars("tm-category-bars", summary.by_category || {});
      renderBars("tm-severity-bars", summary.by_severity || {});
      renderCountriesTable(countries.countries || []);
      renderRecentTable(recent.items || []);

      if (mapsLoadState === "ready" && googleMap && window.google && window.google.maps) {
        const { AdvancedMarkerElement } = await window.google.maps.importLibrary("marker");
        renderGoogleMarkers(AdvancedMarkerElement);
      } else {
        await initGoogleMapIfConfigured();
      }

      // Auto-select first incident if current selection disappeared
      const match = currentIncidents.find((x) => x.incident_id === selectedIncidentId);
      selectIncident(match || currentIncidents[0] || null, false);
    } catch (err) {
      notify(err.message || "Failed to load threat map data.", "error");
    }
  }

  function resetFilters() {
    if ($("tm-search-country")) $("tm-search-country").value = "";
    if ($("tm-filter-category")) $("tm-filter-category").value = "all";
    if ($("tm-filter-severity")) $("tm-filter-severity").value = "all";
    if ($("tm-filter-verified")) $("tm-filter-verified").value = "all";
    if ($("tm-filter-from")) $("tm-filter-from").value = "";
    if ($("tm-filter-to")) $("tm-filter-to").value = "";
    refreshAll();
  }

  function bindEvents() {
    if (initialized) return;
    initialized = true;
    ["tm-filter-category", "tm-filter-severity", "tm-filter-verified", "tm-filter-from", "tm-filter-to"].forEach((id) => {
      $(id)?.addEventListener("change", refreshAll);
    });
    let searchTimer = null;
    $("tm-search-country")?.addEventListener("input", () => {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(refreshAll, 240);
    });
    $("tm-reset-btn")?.addEventListener("click", resetFilters);
    $("tm-refresh-btn")?.addEventListener("click", refreshAll);
    $("tm-sync-live-btn")?.addEventListener("click", syncLiveFeeds);
    $("tm-mode-toggle-btn")?.addEventListener("click", () => {
      currentMode = currentMode === "demo" ? "live" : "demo";
      selectedIncidentId = null;
      refreshAll();
    });
  }

  window.SafeLinkThreatMap = {
    init(context) {
      apiHelper = context && context.apiRequest ? context.apiRequest : null;
      toastFn = context && context.showToast ? context.showToast : null;
      bindEvents();
    },
    onViewChange(viewName) {
      if (viewName === "threat-map") {
        bindEvents();
        refreshAll();
      }
    },
  };
})();
