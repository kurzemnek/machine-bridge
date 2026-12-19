define(['jquery'], function ($) {
  'use strict';

  return function () {
    var self = this;
    var root = null;
    var timer = null;
    var request = null;
    var generation = 0;
    var deadline = 0;
    var code = '';
    var themeObserver = null;
    var endpoint = 'https://amo.kurzemnek.ru/widget/pairing';

    function rgba(value) {
      var match = /^rgba?\(([^)]+)\)$/.exec(value);
      if (!match) return null;
      var values = match[1].split(/[\s,\/]+/).filter(Boolean).map(Number);
      if (values.length < 3 || values.some(function (part) { return !Number.isFinite(part); })) return null;
      return [values[0], values[1], values[2], values.length > 3 ? values[3] : 1];
    }

    function luminance(rgb) {
      var values = rgb.slice(0, 3).map(function (value) {
        value /= 255;
        return value <= 0.04045 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
      });
      return values[0] * 0.2126 + values[1] * 0.7152 + values[2] * 0.0722;
    }

    function syncTheme() {
      if (!root || !root.parentElement) return;
      var backgrounds = [];
      var ancestor = root.parentElement;
      while (ancestor) {
        var background = rgba(window.getComputedStyle(ancestor).backgroundColor);
        if (background && background[3] > 0) backgrounds.push(background);
        if (background && background[3] >= 1) break;
        ancestor = ancestor.parentElement;
      }
      var dark;
      if (backgrounds.length) {
        var composite = [255, 255, 255];
        backgrounds.reverse().forEach(function (background) {
          composite = composite.map(function (channel, index) {
            return background[index] * background[3] + channel * (1 - background[3]);
          });
        });
        dark = luminance(composite) < 0.35;
      } else {
        var foreground = rgba(window.getComputedStyle(root.parentElement).color);
        dark = Boolean(foreground && luminance(foreground) > 0.5);
      }
      root.setAttribute('data-mbw-theme', dark ? 'dark' : 'light');
    }

    function observeTheme() {
      syncTheme();
      if (!window.MutationObserver) return;
      themeObserver = new window.MutationObserver(syncTheme);
      var ancestor = root.parentElement;
      while (ancestor) {
        themeObserver.observe(ancestor, {
          attributes: true,
          attributeFilter: ['class', 'style', 'data-theme', 'data-color-scheme', 'data-amocrm-theme']
        });
        ancestor = ancestor.parentElement;
      }
    }

    function text(key) {
      return self.i18n('bridge')[key];
    }

    function element(tag, className, value) {
      var node = document.createElement(tag);
      if (className) node.className = className;
      if (value !== undefined) node.textContent = value;
      return node;
    }

    function clearCode() {
      code = '';
      deadline = 0;
      if (timer !== null) window.clearInterval(timer);
      timer = null;
      if (root) {
        root.querySelector('.mbw-code').value = '';
        root.querySelector('.mbw-copy').disabled = true;
        root.querySelector('.mbw-self-hosted .mbw-result').hidden = true;
      }
    }

    function status(value, isError) {
      if (!root) return;
      var node = root.querySelector('.mbw-status');
      node.textContent = value;
      node.classList.toggle('mbw-status-error', Boolean(isError));
      node.setAttribute('role', isError ? 'alert' : 'status');
    }

    function setBusy(busy) {
      root.querySelector('.mbw-currency').disabled = busy;
      root.querySelector('.mbw-request').disabled = busy;
      root.setAttribute('aria-busy', busy ? 'true' : 'false');
    }

    function tick() {
      if (!root || !deadline) return;
      var remaining = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      var node = root.querySelector('.mbw-self-hosted .mbw-expiry');
      if (!remaining) {
        clearCode();
        status(text('expired'), true);
        return;
      }
      node.textContent = text('expires') + ' ' + Math.floor(remaining / 60) + ':' + String(remaining % 60).padStart(2, '0');
    }

    function copyCode() {
      if (!code || !deadline || Date.now() >= deadline) {
        tick();
        return;
      }
      var input = root.querySelector('.mbw-code');
      var copiedCode = code;
      function fallback() {
        if (!root || code !== copiedCode || Date.now() >= deadline) return;
        input.focus();
        input.select();
        status(text('copy_manual'), false);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(code).then(function () {
          if (root && code === copiedCode && Date.now() < deadline) status(text('copied'), false);
        }, fallback);
      } else {
        fallback();
      }
    }

    function requestCode() {
      if (!root || request !== null) return;
      var currency = root.querySelector('.mbw-currency').value;
      if (['RUB', 'USD', 'EUR'].indexOf(currency) === -1) {
        status(text('currency_required'), true);
        root.querySelector('.mbw-currency').focus();
        return;
      }
      clearCode();
      var currentGeneration = generation;
      root.querySelector('.mbw-request').textContent = text('requesting');
      setBusy(true);
      status(text('waiting'), false);
      try {
        request = self.$authorizedAjax({
          url: endpoint,
          type: 'POST',
          contentType: 'application/json',
          dataType: 'json',
          timeout: 20000,
          data: JSON.stringify({currency: currency, mode: 'self_hosted'})
        });
        request.done(function (response) {
          if (!root || currentGeneration !== generation) return;
          if (!response || typeof response.code !== 'string' ||
              !/^[A-Za-z0-9_-]{32,256}$/.test(response.code) ||
              !Number.isInteger(response.expires_in) || response.expires_in < 1 || response.expires_in > 3600 ||
              response.currency !== currency || response.mode !== 'self_hosted' ||
              typeof response.subdomain !== 'string' || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(response.subdomain)) {
            status(text('invalid_response'), true);
            return;
          }
          code = response.code;
          deadline = Date.now() + response.expires_in * 1000;
          root.querySelector('.mbw-code').value = code;
          root.querySelector('.mbw-self-hosted .mbw-account').textContent = text('account') + ' ' + response.subdomain + '.amocrm.ru';
          root.querySelector('.mbw-copy').disabled = false;
          root.querySelector('.mbw-self-hosted .mbw-result').hidden = false;
          status(text('ready'), false);
          tick();
          timer = window.setInterval(tick, 1000);
        }).fail(function (error) {
          if (!root || currentGeneration !== generation) return;
          var reason = error && error.status;
          status(reason === 401 || reason === 403 ? text('auth_error') :
            reason === 429 ? text('rate_error') : text('network_error'), true);
        }).always(function () {
          if (!root || currentGeneration !== generation) return;
          request = null;
          setBusy(false);
          root.querySelector('.mbw-request').textContent = text('request');
        });
      } catch (error) {
        request = null;
        setBusy(false);
        root.querySelector('.mbw-request').textContent = text('request');
        status(text('network_error'), true);
      }
    }

    function cleanup() {
      generation += 1;
      if (themeObserver) themeObserver.disconnect();
      themeObserver = null;
      clearCode();
      if (request && typeof request.abort === 'function') request.abort();
      request = null;
      if (root) root.remove();
      root = null;
    }

    function buildCurrencySelect(className, onChange) {
      var label = element('label', 'mbw-currency-label', text('currency'));
      var select = element('select', className);
      [['', 'currency_choose'], ['RUB', 'rub'], ['USD', 'usd'], ['EUR', 'eur']].forEach(function (pair) {
        var option = element('option', '', text(pair[1]));
        option.value = pair[0];
        select.appendChild(option);
      });
      select.addEventListener('change', onChange);
      label.appendChild(select);
      return label;
    }

    function mount(body) {
      cleanup();
      if (!body) return;
      root = element('section', 'machine-bridge-widget');
      root.setAttribute('aria-label', text('title'));
      var style = element('link');
      style.rel = 'stylesheet';
      style.href = self.params.path + '/style.css?v=' + self.get_version();
      root.appendChild(style);
      root.appendChild(element('h2', 'mbw-title', text('title')));
      root.appendChild(element('p', 'mbw-intro', text('intro')));

      var own = element('div', 'mbw-self-hosted');
      own.appendChild(buildCurrencySelect('mbw-currency', function () { clearCode(); status('', false); }));
      own.appendChild(element('p', 'mbw-description', text('currency_help')));
      var action = element('button', 'mbw-request mbw-primary', text('request'));
      action.type = 'button';
      action.addEventListener('click', requestCode);
      own.appendChild(action);
      var result = element('div', 'mbw-result');
      result.hidden = true;
      result.appendChild(element('p', 'mbw-account'));
      var codeLabel = element('label', 'mbw-code-label', text('code'));
      var codeRow = element('span', 'mbw-code-row');
      var input = element('input', 'mbw-code');
      input.type = 'text';
      input.readOnly = true;
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.setAttribute('aria-label', text('code'));
      codeRow.appendChild(input);
      var copy = element('button', 'mbw-copy', text('copy'));
      copy.type = 'button';
      copy.disabled = true;
      copy.addEventListener('click', copyCode);
      codeRow.appendChild(copy);
      codeLabel.appendChild(codeRow);
      result.appendChild(codeLabel);
      result.appendChild(element('p', 'mbw-expiry'));
      result.appendChild(element('p', 'mbw-next', text('next')));
      result.appendChild(element('p', 'mbw-description', text('oauth_next')));
      own.appendChild(result);
      root.appendChild(own);

      var live = element('p', 'mbw-status');
      live.setAttribute('role', 'status');
      live.setAttribute('aria-live', 'polite');
      root.appendChild(live);
      body.appendChild(root);
      observeTheme();
    }

    this.callbacks = {
      render: function () { return true; },
      init: function () { return true; },
      bind_actions: function () { return true; },
      settings: function ($settings_body) {
        mount($settings_body && $settings_body[0] ? $settings_body[0] : $settings_body);
        return true;
      },
      onSave: function () { return true; },
      destroy: function () { cleanup(); return true; }
    };
    return this;
  };
});
