export function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string,
  className?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

export function id<T extends HTMLElement = HTMLElement>(name: string): T {
  const node = document.getElementById(name);
  if (!node) throw new Error('Missing viewer element ' + name);
  return node as T;
}

export function metadata(entries: [string, string | HTMLElement][]) {
  const list = element('dl', undefined, 'meta');
  for (const [label, value] of entries) {
    const row = element('div');
    const term = element('dd');
    term.append(value);
    row.append(element('dt', label), term);
    list.append(row);
  }
  return list;
}
