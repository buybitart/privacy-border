// Runs in the Chrome extension isolated world.
// It moves safe, JSON-like events from the page hook to the service worker.
(() => {
  'use strict';

  const EVENT_MARKER = '__PRIVACY_BORDER_EVENT__';
  const CONTROL_MARKER = '__PRIVACY_BORDER_CONTROL__';
  const MAX_BATCH = 300;

  function postControl(enabled) {
    window.postMessage({
      [CONTROL_MARKER]: true,
      command: 'setRecording',
      enabled: Boolean(enabled)
    }, '*');
  }

  function trimEvents(events) {
    if (!Array.isArray(events)) return [];
    return events
      .filter(event => event && typeof event === 'object')
      .slice(0, MAX_BATCH);
  }

  function getRuntime() {
    try {
      return globalThis.chrome?.runtime?.id ? globalThis.chrome.runtime : null;
    } catch (_) {
      return null;
    }
  }

  async function sendEvents(events) {
    const safeEvents = trimEvents(events);
    if (!safeEvents.length) return;
    const runtime = getRuntime();
    if (!runtime?.sendMessage) return;
    try {
      await runtime.sendMessage({
        type: 'SI_LOG_BATCH',
        events: safeEvents
      });
    } catch (_) {
      // The service worker may be waking up, the tab may be closing,
      // or the extension may be reloading. Do not break the page.
    }
  }

  async function syncRecordingState() {
    const runtime = getRuntime();
    if (!runtime?.sendMessage) {
      postControl(true);
      return;
    }
    try {
      const response = await runtime.sendMessage({ type: 'SI_GET_STATE' });
      postControl(response?.enabled !== false);
    } catch (_) {
      postControl(true);
    }
  }

  window.addEventListener('message', event => {
    if (event.source !== window) return;
    const payload = event.data;
    if (!payload || payload[EVENT_MARKER] !== true) return;

    if (Array.isArray(payload.events)) {
      sendEvents(payload.events);
      return;
    }
    if (payload.event) sendEvents([payload.event]);
  }, false);

  const runtime = getRuntime();
  if (runtime?.onMessage?.addListener) {
    runtime.onMessage.addListener(message => {
      if (message?.type === 'SI_SET_RECORDING') {
        postControl(message.enabled !== false);
      }
    });
  }

  syncRecordingState();
})();
