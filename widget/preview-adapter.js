/* Local preview boundary. This file is never included in widget.zip. */
(function () {
  'use strict';
  var dictionaries = {};
  var widget;
  var Constructor;
  window.previewRequests = [];
  window.define = function (dependencies, factory) {
    Constructor = factory({});
    Promise.all(['ru', 'en'].map(function (language) {
      return fetch('i18n/' + language + '.json').then(function (response) { return response.json(); }).then(function (dictionary) { dictionaries[language] = dictionary; });
    })).then(mount);
  };
  function deferred() {
    var done = [], fail = [], always = [], finished = false;
    return {
      done: function (fn) { done.push(fn); return this; },
      fail: function (fn) { fail.push(fn); return this; },
      always: function (fn) { always.push(fn); return this; },
      resolve: function (value) { if (finished) return; finished = true; done.forEach(function (fn) { fn(value); }); always.forEach(function (fn) { fn(); }); },
      reject: function (value) { if (finished) return; finished = true; fail.forEach(function (fn) { fn(value); }); always.forEach(function (fn) { fn(); }); },
      abort: function () { this.reject({status: 0}); }
    };
  }
  function mount() {
    if (widget) widget.callbacks.destroy();
    widget = new Constructor();
    widget.params = {path: '.'};
    widget.get_version = function () { return '0.6.3'; };
    widget.i18n = function (key) { return dictionaries[document.getElementById('preview-language').value][key]; };
    widget.$authorizedAjax = function (options) {
      window.previewRequests.push(options);
      var pending = deferred();
      var scenario = document.getElementById('preview-scenario').value;
      var body = JSON.parse(options.data);
      window.setTimeout(function () {
        if (scenario === 'network') pending.reject({status: 0});
        else if (scenario === 'auth') pending.reject({status: 403});
        else pending.resolve({code: scenario === 'invalid' ? '<bad>' : 'DEMO-ONLY-8K7M2F4N5Q9P6R3S1T0V4W2X7Y5Z', expires_in: scenario === 'short' ? 3 : 600, subdomain: 'example', currency: body.currency, mode: body.mode});
      }, 650);
      return pending;
    };
    widget.callbacks.render();
    widget.callbacks.init();
    widget.callbacks.bind_actions();
    widget.callbacks.settings([document.getElementById('preview-settings')]);
    window.previewWidget = widget;
  }
  document.getElementById('preview-language').addEventListener('change', mount);
  document.getElementById('preview-theme').addEventListener('change', function (event) {
    document.body.setAttribute('data-theme', event.target.value);
  });
  document.getElementById('native-save').addEventListener('click', function () {
    document.getElementById('preview-native-status').textContent = widget.callbacks.onSave() === true ? 'Штатное сохранение не изменено.' : '';
  });
}());
