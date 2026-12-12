// OpenWises: copy from IDE webviews (Claude chat panel and others) keeps
// non-Latin text intact when pasted into rich-text apps.
//
// The browser writes the text/html clipboard flavour of a webview copy as
// UTF-8 without any charset declaration; apps such as macOS Notes, Word or
// Mail then read it as Latin-1/MacRoman and Chinese turns into mojibake
// ("河内" -> "æ²³å…"). This script is loaded by the webview host page
// (pre/index.html) and adds a copy listener to every webview content frame
// that writes the same selection with <meta charset="utf-8"> in front of
// the html, plus the plain-text flavour. It does not touch any extension.
(() => {
	'use strict';
	const META = '<meta charset="utf-8">';
	const hooked = new WeakSet();

	function selectionHtml(win, sel) {
		const box = win.document.createElement('div');
		for (let i = 0; i < sel.rangeCount; i++) {
			box.appendChild(sel.getRangeAt(i).cloneContents());
		}
		return box.innerHTML;
	}

	function isTextField(el) {
		if (!el) { return false; }
		const tag = el.tagName;
		return tag === 'INPUT' || tag === 'TEXTAREA' || el.isContentEditable;
	}

	function onCopy(win, e) {
		const dt = e.clipboardData;
		if (!dt) { return; }
		let html;
		let text;
		if (e.defaultPrevented) {
			// The page wrote its own flavours (e.g. the chat's formula copy):
			// keep them, only declare the charset of the html.
			html = dt.getData('text/html');
			text = dt.getData('text/plain');
			if (!html) { return; }
		} else {
			if (isTextField(win.document.activeElement)) { return; } // plain text only
			const sel = win.getSelection();
			if (!sel || sel.isCollapsed || sel.rangeCount === 0) { return; }
			text = sel.toString();
			if (!text) { return; }
			html = selectionHtml(win, sel);
		}
		if (/^\s*<meta charset=/i.test(html)) { return; }
		try {
			dt.setData('text/plain', text);
			dt.setData('text/html', META + html);
			e.preventDefault();
		} catch {
			// leave the browser's own copy in place
		}
	}

	function hook(frame) {
		let win;
		try { win = frame.contentWindow; } catch { return; }
		if (!win || hooked.has(win)) { return; }
		hooked.add(win);
		// Window, bubble phase: runs after the page's own copy handlers.
		win.addEventListener('copy', (e) => onCopy(win, e));
	}

	function scan() {
		const active = document.getElementById('active-frame');
		if (active) { hook(active); }
	}

	// The host replaces the content document and then renames the frame to
	// "active-frame"; hooking at that point survives the document rewrite.
	const start = () => {
		new MutationObserver(scan).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['id'] });
		scan();
	};
	if (document.body) { start(); } else { document.addEventListener('DOMContentLoaded', start); }
})();
