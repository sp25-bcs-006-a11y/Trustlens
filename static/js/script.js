
document.addEventListener("DOMContentLoaded", function () {
  const passwordInput = document.getElementById("password");
  const togglePassword = document.getElementById("togglePassword");
  if (passwordInput && togglePassword) {
    togglePassword.addEventListener("click", function () {
      const reveal = passwordInput.type === "password";
      passwordInput.type = reveal ? "text" : "password";
      togglePassword.textContent = reveal ? "Hide" : "Show";
      togglePassword.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
      togglePassword.setAttribute("aria-pressed", String(reveal));
    });
  }

  const generator = document.getElementById("passwordGenerator");
  if (generator && window.crypto && window.crypto.getRandomValues) {
    const output = document.getElementById("generatedPassword");
    const message = document.getElementById("generatorMessage");
    const lengthInput = document.getElementById("generatedLength");
    const symbolsInput = document.getElementById("generatedSymbols");

    function secureIndex(maximum) {
      const range = 0x100000000;
      const limit = range - (range % maximum);
      const value = new Uint32Array(1);
      do {
        window.crypto.getRandomValues(value);
      } while (value[0] >= limit);
      return value[0] % maximum;
    }

    function shuffled(value) {
      const characters = value.slice();
      for (let index = characters.length - 1; index > 0; index -= 1) {
        const other = secureIndex(index + 1);
        [characters[index], characters[other]] = [characters[other], characters[index]];
      }
      return characters;
    }

    function makePassword(length, includeSymbols) {
      const classes = ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"];
      if (includeSymbols) classes.push("!#$%&()*+,-./:;<=>?@[]^_{|}~");
      if (length < classes.length || length > 64) {
        throw new Error("Choose a length from " + classes.length + " to 64.");
      }
      const alphabet = classes.join("");
      const characters = classes.map(function (characterClass) {
        return characterClass[secureIndex(characterClass.length)];
      });
      while (characters.length < length) {
        characters.push(alphabet[secureIndex(alphabet.length)]);
      }
      return shuffled(characters).join("");
    }

    function showGenerated(value) {
      output.textContent = value;
      if (message) message.textContent = "Generated locally. It was not sent to ExtensionGuard.";
    }

    const generatePasswordButton = document.getElementById("generatePassword");
    if (generatePasswordButton) {
      generatePasswordButton.addEventListener("click", function () {
        try {
          showGenerated(makePassword(
            Number.parseInt(lengthInput.value, 10),
            symbolsInput.checked
          ));
        } catch (error) {
          if (message) message.textContent = error.message;
        }
      });
    }

    const generatePassphraseButton = document.getElementById("generatePassphrase");
    if (generatePassphraseButton) {
      generatePassphraseButton.addEventListener("click", function () {
        const words = (generator.dataset.passphraseWords || "").split(",").filter(Boolean);
        if (words.length < 6) {
          if (message) message.textContent = "The passphrase wordlist is unavailable.";
          return;
        }
        const count = 4 + secureIndex(3);
        const selected = [];
        for (let index = 0; index < count; index += 1) {
          selected.push(words[secureIndex(words.length)]);
        }
        showGenerated(selected.join("-"));
      });
    }

    const copyButton = document.getElementById("copyGenerated");
    if (copyButton) {
      copyButton.addEventListener("click", function () {
        if (!output.textContent || !navigator.clipboard) {
          if (message) message.textContent = "Generate a value first, then copy it from the field.";
          return;
        }
        navigator.clipboard.writeText(output.textContent).then(function () {
          if (message) message.textContent = "Copied. Store it in a trusted password manager.";
        }).catch(function () {
          if (message) message.textContent = "Copy was unavailable; select the generated value manually.";
        });
      });
    }
  }

  document.querySelectorAll("form[data-confirm]").forEach(function (confirmForm) {
    confirmForm.addEventListener("submit", function (event) {
      if (!window.confirm(confirmForm.dataset.confirm)) event.preventDefault();
    });
  });

  const fileInput = document.getElementById("manifest");
  const fileLabel = document.getElementById("fileLabel");
  const form = document.getElementById("uploadForm");
  const uploadZone = document.querySelector(".upload-zone");

  function showSelectedFile(file) {
    if (fileLabel) {
      fileLabel.textContent = file ? file.name : "Choose a manifest.json file";
    }
  }

  if (fileInput && fileLabel) {
    fileInput.addEventListener("change", function () {
      const file = fileInput.files && fileInput.files[0];
      showSelectedFile(file);
    });
  }

  if (fileInput && uploadZone) {
    ["dragenter", "dragover"].forEach(function (eventName) {
      uploadZone.addEventListener(eventName, function (event) {
        event.preventDefault();
        uploadZone.classList.add("is-dragging");
      });
    });

    ["dragleave", "drop"].forEach(function (eventName) {
      uploadZone.addEventListener(eventName, function (event) {
        event.preventDefault();
        uploadZone.classList.remove("is-dragging");
      });
    });

    uploadZone.addEventListener("drop", function (event) {
      const file = event.dataTransfer && event.dataTransfer.files[0];
      if (!file) return;
      const transfer = new DataTransfer();
      transfer.items.add(file);
      fileInput.files = transfer.files;
      showSelectedFile(file);
    });
  }

  if (form && fileInput) {
    form.addEventListener("submit", function (event) {
      const file = fileInput.files && fileInput.files[0];
      if (!file) {
        event.preventDefault();
        alert("Please choose a manifest.json file.");
      } else if (!file.name.toLowerCase().endsWith(".json")) {
        event.preventDefault();
        alert("Only .json files are accepted.");
      } else if (file.size > 1024 * 1024) {
        event.preventDefault();
        alert("The maximum file size is 1 MB.");
      }
    });
  }

  const search = document.getElementById("permissionSearch");
  const riskFilter = document.getElementById("riskFilter");
  const permissionRows = Array.from(document.querySelectorAll(".permission-row"));
  const filterCount = document.getElementById("filterCount");
  const noMatches = document.getElementById("noMatches");
  const permissionGroups = document.getElementById("permissionGroups");

  function filterPermissions() {
    if (!search || !riskFilter) return;
    const query = search.value.trim().toLowerCase();
    const selectedRisk = riskFilter.value;
    let visibleRows = 0;

    permissionRows.forEach(function (row) {
      const matchesSearch = row.dataset.permission.includes(query);
      const matchesRisk = selectedRisk === "all" || row.dataset.risk === selectedRisk;
      const visible = matchesSearch && matchesRisk;
      row.hidden = !visible;
      if (visible) visibleRows += 1;
    });

    document.querySelectorAll("[data-category-section]").forEach(function (section) {
      const hasVisibleRows = section.querySelector(".permission-row:not([hidden])");
      section.hidden = !hasVisibleRows;
    });
    if (filterCount) {
      filterCount.textContent = visibleRows + (visibleRows === 1 ? " permission" : " permissions");
    }
    if (noMatches) noMatches.classList.toggle("d-none", visibleRows > 0 || permissionRows.length === 0);
    if (permissionGroups) permissionGroups.classList.toggle("d-none", permissionRows.length === 0);
  }

  if (search && riskFilter) {
    search.addEventListener("input", filterPermissions);
    riskFilter.addEventListener("change", filterPermissions);
  }
});

/* UI polish: loading buttons, count-up, copy, meters. No inline code (CSP). */
document.addEventListener("DOMContentLoaded", function () {
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  document.querySelectorAll("form[data-loading]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (event.defaultPrevented) return;
      const button = form.querySelector("button[type=submit]");
      if (!button || button.dataset.busy) return;
      button.dataset.busy = "1";
      const label = button.querySelector(".btn-label") || button;
      label.textContent = form.dataset.loading;
      const steps = (form.dataset.steps || "").split("|").filter(Boolean);
      if (steps.length > 1) {
        let i = 0;
        label.textContent = steps[0] + "…";
        const timer = window.setInterval(function () {
          i += 1;
          label.textContent = steps[Math.min(i, steps.length - 1)] + "…";
          if (i >= steps.length - 1) window.clearInterval(timer);
        }, 2200);
      }
      button.classList.add("is-loading");
      window.setTimeout(function () { button.disabled = true; }, 0);
    });
  });
  window.addEventListener("pageshow", function (event) {
    if (!event.persisted) return;
    document.querySelectorAll("button.is-loading").forEach(function (b) { b.disabled = false; b.classList.remove("is-loading"); delete b.dataset.busy; });
  });

  /* The risk marker slides to its position once, when a result opens. */
  if (!reduce) {
    document.querySelectorAll(".scale").forEach(function (scale) {
      scale.classList.add("is-armed");
      window.requestAnimationFrame(function () {
        window.requestAnimationFrame(function () { scale.classList.remove("is-armed"); });
      });
    });
  }

  document.querySelectorAll("[data-count-to]").forEach(function (el) {
    const target = parseInt(el.dataset.countTo, 10);
    if (isNaN(target) || reduce) { return; }
    const start = performance.now();
    const duration = 700;
    function tick(now) {
      const t = Math.min(1, (now - start) / duration);
      el.textContent = String(Math.round(target * (1 - Math.pow(1 - t, 3))));
      if (t < 1) window.requestAnimationFrame(tick);
    }
    el.textContent = "0";
    window.requestAnimationFrame(tick);
  });

  document.querySelectorAll("progress.score-meter").forEach(function (bar) {
    const value = bar.value;
    if (reduce) return;
    bar.value = 0;
    window.requestAnimationFrame(function () { window.setTimeout(function () { bar.value = value; }, 60); });
  });

  document.querySelectorAll("[data-copy-target]").forEach(function (button) {
    button.addEventListener("click", function () {
      const source = document.getElementById(button.dataset.copyTarget);
      if (!source || !navigator.clipboard) return;
      navigator.clipboard.writeText(source.textContent.trim()).then(function () {
        button.textContent = "Copied";
        window.setTimeout(function () { button.textContent = "Copy"; }, 1800);
      });
    });
  });
});

/* Email page helpers */
document.addEventListener("DOMContentLoaded", function () {
  const file = document.getElementById("emailFile");
  const label = document.getElementById("emailFileLabel");
  const text = document.getElementById("emailText");
  if (!file || !text) return;
  const zone = file.closest(".upload-zone");
  function show() { label.textContent = file.files.length ? file.files[0].name : "Choose an .eml file"; }
  file.addEventListener("change", show);
  if (zone) {
    ["dragenter", "dragover"].forEach(function (n) { zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.add("is-dragging"); }); });
    ["dragleave", "drop"].forEach(function (n) { zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.remove("is-dragging"); }); });
    zone.addEventListener("drop", function (e) {
      const f = e.dataTransfer && e.dataTransfer.files[0];
      if (!f) return;
      const t = new DataTransfer(); t.items.add(f); file.files = t.files; show();
    });
  }
  const tabPaste = document.getElementById("tab-paste");
  if (tabPaste) tabPaste.addEventListener("click", function () { file.value = ""; show(); });
  const paste = document.getElementById("pasteClipboard");
  if (paste) paste.addEventListener("click", function () {
    if (!navigator.clipboard || !navigator.clipboard.readText) { text.focus(); return; }
    navigator.clipboard.readText().then(function (t) { text.value = t; }).catch(function () { text.focus(); });
  });
  const clear = document.getElementById("clearEmail");
  if (clear) clear.addEventListener("click", function () { text.value = ""; text.focus(); });
});

// Click-to-fill examples: <a data-fill="#input" data-value="text">
document.addEventListener("click", function (event) {
  var link = event.target.closest("[data-fill]");
  if (!link) return;
  event.preventDefault();
  var field = document.querySelector(link.getAttribute("data-fill"));
  if (field) { field.value = link.getAttribute("data-value") || ""; field.focus(); }
});

document.addEventListener("click", function (event) {
  if (event.target.closest("[data-print]")) {
    document.querySelectorAll("details").forEach(function (d) { d.open = true; });
    window.print();
  }
});

// Light/dark theme, remembered per browser (storage may be unavailable).
(function () {
  var root = document.documentElement;
  function apply(theme) {
    root.setAttribute("data-bs-theme", theme);
    var icon = document.querySelector("[data-theme-toggle] i");
    if (icon) icon.className = "bi " + (theme === "dark" ? "bi-sun" : "bi-moon-stars");
  }
  var saved = null;
  try { saved = localStorage.getItem("eg-theme"); } catch (e) {}
  if (!saved && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) saved = "dark";
  apply(saved === "dark" ? "dark" : "light");
  document.addEventListener("click", function (event) {
    if (!event.target.closest("[data-theme-toggle]")) return;
    var next = root.getAttribute("data-bs-theme") === "dark" ? "light" : "dark";
    apply(next);
    try { localStorage.setItem("eg-theme", next); } catch (e) {}
  });
})();


// Breach fallback: ask the breach service from the browser, then post the raw answer back to be parsed.
document.addEventListener("submit", function (event) {
  var form = event.target.closest("form[data-browser-breach]");
  if (!form || form.getAttribute("data-ready") === "1") return;
  event.preventDefault();
  var msg = form.querySelector("[data-browser-msg]");
  var email = form.querySelector('input[name="email"]').value;
  var base = "https://api.xposedornot.com/v1/";
  var say = function (text) { if (msg) msg.textContent = text; };
  say("Asking the service from your browser...");
  fetch(base + "check-email/" + encodeURIComponent(email), { headers: { Accept: "application/json" } })
    .then(function (r) { return r.text().then(function (body) { return { status: r.status, body: body }; }); })
    .then(function (first) {
      form.querySelector('input[name="check_status"]').value = String(first.status);
      form.querySelector('input[name="check_json"]').value = first.body;
      var found = first.status === 200;
      if (!found) return "";
      return fetch(base + "breach-analytics?email=" + encodeURIComponent(email), { headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.text() : ""; }).catch(function () { return ""; });
    })
    .then(function (extra) {
      form.querySelector('input[name="analytics_json"]').value = extra || "";
      form.setAttribute("data-ready", "1");
      form.submit();
    })
    .catch(function () {
      say("Your browser could not reach the service either (blocked network, or the service refuses browser requests). Try another network, or add an API key.");
    });
});
