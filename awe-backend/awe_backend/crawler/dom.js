() => {
  const links = [], actions = [], forms = [], structure = [];
  const selector = element => {
    if (element.id) return '#' + CSS.escape(element.id);
    const parts = [];
    for (let node = element; node && node.nodeType === 1 && parts.length < 12; node = node.parentElement) {
      const name = node.tagName.toLowerCase();
      const siblings = node.parentElement ? [...node.parentElement.children].filter(other => other.tagName === node.tagName) : [];
      parts.unshift(name + (siblings.length > 1 ? ':nth-of-type(' + (siblings.indexOf(node) + 1) + ')' : ''));
      if (node.parentNode instanceof ShadowRoot) {
        return selector(node.parentNode.host) + ' >> ' + parts.join(' > ');
      }
      if (node.id) { parts[0] = '#' + CSS.escape(node.id); break; }
    }
    return parts.join(' > ');
  };
  const walk = root => {
    for (const node of root.querySelectorAll('*')) {
      if (structure.length > 15000) break;
      if (node.shadowRoot) { structure.push(node.shadowRoot.innerHTML.slice(0,100000)); walk(node.shadowRoot); }
      if (node.matches('script[src]')) links.push({url: node.src, kind: 'script'});
      if (node.matches('a[href],area[href],iframe[src],link[href], [data-href], [data-url]')) {
        const raw = node.getAttribute('href') || node.getAttribute('src') || node.getAttribute('data-href') || node.getAttribute('data-url');
        if (raw && (!raw.startsWith('#') || raw.startsWith('#/') || raw.startsWith('#!'))) {
          try { links.push({url:new URL(raw, document.baseURI).href, kind:'dom'}); } catch {}
        }
      }
      const visible = node.getBoundingClientRect().width > 0 && node.getBoundingClientRect().height > 0 && getComputedStyle(node).visibility !== 'hidden';
      if (!visible) continue;
      if (node.matches('form')) forms.push({selector: selector(node), action: node.action || location.href, method: node.method.toUpperCase(),
        fields:[...node.querySelectorAll('input,select,textarea')].map(input => ({name:input.name,type:input.type,required:input.required})), label:(node.innerText || '').slice(0,200)});
      if (node.matches(window.__aweClickSelectors || 'a[href],button,[role=button],input[type=submit],[onclick]')) {
        actions.push({selector:selector(node), label:(node.innerText || node.getAttribute('aria-label') || node.value || '').slice(0,200),
          href:node.href || '', type:node.form ? node.type || '' : '', tag:node.tagName.toLowerCase()});
      }
    }
  };
  walk(document);
  return {url:location.href, title:document.title, html:document.documentElement.outerHTML.slice(0,2000000), shadow:structure.join('\n').slice(0,1000000), links:links.slice(0,5000), forms:forms.slice(0,100), actions:actions.slice(0,500)};
}
