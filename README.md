# Privacy Border

> Runtime proof for browser-side privacy signals.  
> Chrome extension. Local reports only. No server upload.

<p align="center"> <img src="https://github.com/user-attachments/assets/0b5244c0-b12a-4d76-9a80-496da9d80a96" alt="Privacy Border screenshot" width="360" /> </p>


## Problem

Some protection scripts run before the user can see the page. The page may still be blank, but JavaScript is already active in the browser. This code can load from a third-party domain, block page load, use packed code, decode data at runtime, open network channels, test local ports, check browser extensions, and save browser state.

This is not always malware. It can be anti-bot or anti-fraud code. The privacy problem is different: the user often does not see a clear notice before the browser is checked. A local port check, extension check, long-life cookie, or encoded WebSocket payload can describe the user device or browser setup. This can become a device fingerprint.

Privacy Border records this behavior as proof. It does not attack the site. It does not bypass access. It watches browser APIs while the page runs and saves only technical proof.

## Main detection pattern

The main alert is `early-privacy-gate`. It means that code runs before page load or before consent, and the same code path uses privacy-sensitive browser APIs.

| Part | What Privacy Border watches | Why it matters |
|---|---|---|
| Early load | `resource.script` before `DOMContentLoaded` or `window.load` | The script starts before the user can react. |
| Third-party code | external script host and source URL | The page trusts outside code in the user browser. |
| Dynamic code | `eval`, `Function()` | The real code can be made at runtime. |
| Runtime decode | `atob`, `TextDecoder`, `Uint8Array`, `charCodeAt` | Hidden data can appear only after run. |
| Obfuscation shape | XOR-like logic, hex strings, short names, switch decoder | The logic is harder to review. |
| Local device checks | `127.0.0.1`, private IP, local port targets | The page can test the local machine. |
| Live channel | `WebSocket`, `ws://`, `wss://` | Browser signals can move in real time. |
| Extension probes | `chrome.runtime`, `chrome-extension://` | The page can learn installed tools. |
| State storage | cookies, `localStorage`, `sessionStorage` | The page can keep user state. |
| Background timing | `setTimeout`, `setInterval`, 5 ms, 2.5 sec pause | Checks can run fast or hide in time gaps. |

## Concrete patterns from public research

A known pattern is an external protection script that loads very early. It can be placed high in HTML and run before the main page content. In the strong case it is synchronous, so the page waits for it. The user may only see a loading state while checks run.

The technical shape is usually packed JavaScript. The code can use an IIFE, one-letter names, many small functions, `Function()`, and anti-debug logic. Data can move through Base64, XOR, hex strings, and hashes such as MD5. This does not prove abuse, but it makes review harder.

Local port checks are a high-signal pattern. Ports such as `3389`, `5900`, `5901`, `135`, and `7070` can show RDP, VNC, RPC, XMPP, AnyDesk, or other local services. A real device can have such ports open. A bot, sandbox, headless browser, or container may not. This makes port state useful for profiling.

Timer logic is part of the pattern. A `5 ms` interval can test many targets very fast. A `2.5 sec` pause can change behavior after a signal. Async code, promises, `fetch`, WebSocket, and non-blocking timers let checks continue in the background.

Extension checks are also important. A page may test browser extension URLs or APIs to find ad blockers, captcha solvers, WebRTC blockers, privacy tools, or security tools. Privacy Border treats this as a strong browser-fingerprint signal when it happens with early load, encoded data, or network traffic.


## Signal levels

| Level | Meaning |
|---|---|
| Low | One weak signal: timer, fetch, storage, script load, image request. Normal alone. |
| Medium | Several groups together: early script plus cookies, storage, XHR/fetch, or timers. Needs review. |
| High | Before consent plus dynamic code, runtime decode, packed code, cookies, storage, or network. Strong privacy signal. |
| Critical | Port scan, local/private checks, WebSocket, extension probe, and decode or dynamic code before consent. Urgent review. |

Single API severity is simpler: `eval()` and `Function()` are High. `document.write`, `innerHTML`, `crypto.getRandomValues`, `window.open`, and `postMessage` are Medium. Timers, storage, XHR/fetch, WebSocket, image requests, and script loads are Low, but they matter when grouped before consent.

## Install and test

Use portable Chrome or a new clean Chrome profile. Open `chrome://extensions/`, enable Developer mode, click `Load unpacked`, select the extension folder, open one test page, then export Markdown and JSON.
For clean proof, disable other extensions, clear site data, test one URL, wait the same time, and repeat the run.

## Use сases

Privacy Border is for people who care about browser privacy and want proof, not guesses.
It is useful for privacy researchers, open-source maintainers, security reviewers, bug bounty reporters, journalists, site owners, and users who want to see what a page does before consent.
It is also useful when a website says “we respect privacy”, but still loads early third-party JavaScript. Privacy Border helps check the real browser behavior.


## Open-source project

Privacy Border is an open-source project. The goal is simple: the user should be able to read the code, run the extension locally, and check what the tool records.
The project is local-first. Reports stay on the user machine. The extension does not need an account, does not upload telemetry, and does not store full cookie or storage values.
Contributions should keep this rule:

```text
no telemetry
no remote code
no private value storage
no silent upload
clear proof fields only
```


## Related privacy tools

Privacy Border is in the same privacy area as other open-source or public privacy tools, but it has a different job.

| Project | Main job | Difference |
|---|---|---|
| [uBlock Origin](https://github.com/gorhill/uBlock) | blocks ads, trackers, miners, and bad lists | Privacy Border records proof; it does not block |
| [Privacy Badger](https://github.com/EFForg/privacybadger) | learns to block hidden trackers | Privacy Border shows runtime signals and report facts |
| [DuckDuckGo Privacy Extension](https://github.com/duckduckgo/duckduckgo-privacy-extension) | adds browser tracking protection | Privacy Border is for local technical review |
| [OpenWPM](https://github.com/openwpm/OpenWPM) | measures web privacy at large scale | Privacy Border is small, manual, and browser-side |

Privacy Border is for one clear task:

```text
Show early browser-side privacy signals in a local proof report.
```

## Contributing

Good contributions make the proof more clear and more safe.
Good PRs are detector rules, false-positive notes, browser compatibility fixes, report wording, UI fixes, tests, and example reports with private data removed.
Do not add telemetry, remote JavaScript, server upload, account login, cookie value storage, storage value storage, or hidden network calls. Privacy Border must stay local-first.
Before a PR, run syntax checks, test in a clean Chrome profile, export Markdown and JSON, and explain what signal changed.


## Security

Do not open a public issue with exploit steps, private proof data, or abuse details.
Report security issues privately first. Include the extension version, browser version, tested URL, steps to reproduce, expected result, actual result, and safe screenshots or logs.
Security reports should use careful words. A Privacy Border alert is a browser-side signal. It is not proof of malware, data theft, or a confirmed vulnerability.


## License

License is not selected yet.
The project is public for privacy review and testing. The code can be read and tested locally.
Reuse, redistribution, and modified versions are not allowed until a license is added.
A clear open-source license will be added before the first stable release.