// rustyfin web player JS shim.
//
// The Rust/WASM player drives a native <video> element directly for everything
// it can (set src, play/pause, currentTime, events) via web-sys. The one thing
// it can't do from Rust is instantiate hls.js for the transcode (HLS) path, so
// this shim exposes just that: attach an hls.js instance to a <video> for an
// m3u8 source, and tear it down. No app data flows through here — the only
// argument is a server-built same-origin URL.
(function () {
  "use strict";

  // Attach an HLS source to `video`. Uses hls.js where supported (Chromium,
  // Firefox); falls back to the element's native HLS (Safari). The hls.js
  // instance is stashed on the element so rfinDetachHls can destroy it.
  window.rfinAttachHls = function (video, src) {
    if (!video) return;
    if (window.Hls && window.Hls.isSupported()) {
      var hls = new window.Hls({ enableWorker: true, lowLatencyMode: false });
      video._rfinHls = hls;
      hls.loadSource(src);
      hls.attachMedia(video);
    } else {
      // Native HLS (Safari/iOS) — the browser handles the playlist itself.
      video.src = src;
    }
  };

  // Destroy any hls.js instance attached to `video` and release its buffers.
  // On the native-HLS (Safari) path there's no hls.js instance — clear the src
  // so the element releases the stream if it ever outlives the component.
  window.rfinDetachHls = function (video) {
    if (!video) return;
    if (video._rfinHls) {
      try { video._rfinHls.destroy(); } catch (e) { /* already gone */ }
      video._rfinHls = null;
    } else {
      try { video.removeAttribute("src"); video.load(); } catch (e) { /* ignore */ }
    }
  };
})();
