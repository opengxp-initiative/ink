import { runInNewContext } from 'node:vm';

type Listener = (event: { preventDefault(): void; key?: string }) => void;

class FixtureElement {
  readonly dataset: Record<string, string> = {};
  readonly children: (FixtureElement | string)[] = [];
  readonly classes = new Set<string>();
  readonly classList = { add: (value: string) => this.classes.add(value) };
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Listener>();
  hidden = false;
  href = '';
  download = '';
  value = '';
  files: File[] = [];

  constructor(readonly tag: string) {}

  get childNodes() {
    return this.children;
  }

  get textContent(): string {
    return this.children.map(child => (typeof child === 'string' ? child : child.textContent)).join('');
  }

  set textContent(value: string) {
    this.replaceChildren(value);
  }

  append(...children: (FixtureElement | string)[]) {
    for (const child of children) {
      if (typeof child !== 'string' && child.tag === '#fragment') this.children.push(...child.children);
      else this.children.push(child);
    }
  }

  replaceChildren(...children: (FixtureElement | string)[]) {
    this.children.length = 0;
    this.append(...children);
  }

  setAttribute(name: string, value: string) {
    this.attributes.set(name, value);
  }

  addEventListener(name: string, listener: Listener) {
    this.listeners.set(name, listener);
  }

  signal(name: string) {
    this.listeners.get(name)?.({ preventDefault() {} });
  }
}

/**
 * Runs the shipped script and actual WASM using the viewer's DOM boundary. HTML and CSS are checked separately
 * because a Node VM does not perform browser layout or print pagination.
 */
export function runViewer(html: string) {
  const nodes = new Map<string, FixtureElement>();
  for (const match of html.matchAll(/<([a-z]+)[^>]*\sid="([\w-]+)"([^>]*)>/g)) {
    const node = new FixtureElement(match[1]);
    node.hidden = /\bhidden\b/.test(match[3]);
    nodes.set(match[2], node);
  }
  const id = (name: string) => {
    const node = nodes.get(name);
    if (!node) throw new Error('Missing fixture node ' + name);
    return node;
  };
  Object.assign(id('requirement-search'), { closest: () => undefined });
  const network: string[] = [];
  const forbidden = (api: string) => () => {
    network.push(api);
    throw new Error(api + ' attempted in the offline viewer');
  };
  const frames: (() => void)[] = [];
  const downloads: Blob[] = [];
  const blobs = new Map<string, Blob>();
  runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? '', {
    atob,
    Blob,
    URL: {
      createObjectURL(blob: Blob) {
        const url = 'blob:fixture/' + downloads.length;
        blobs.set(url, blob);
        return url;
      },
      revokeObjectURL: (url: string) => blobs.delete(url),
    },
    setTimeout: (callback: () => void) => callback(),
    TextDecoder,
    TextEncoder,
    document: {
      createElement(tag: string) {
        const node = new FixtureElement(tag);
        if (tag === 'a')
          Object.assign(node, {
            click() {
              const blob = blobs.get(node.href);
              if (!node.download || !blob) return forbidden('remote download')();
              downloads.push(blob);
            },
          });
        return node;
      },
      createDocumentFragment: () => new FixtureElement('#fragment'),
      getElementById: id,
    },
    fetch: forbidden('fetch'),
    XMLHttpRequest: forbidden('XMLHttpRequest'),
    WebSocket: forbidden('WebSocket'),
    EventSource: forbidden('EventSource'),
    requestAnimationFrame: (frame: () => void) => frames.push(frame),
    window: {},
  });
  const settle = () => new Promise<void>(resolve => setImmediate(resolve));
  const finish = async () => {
    await settle();
    while (frames.length) frames.shift()?.();
    await settle();
  };
  return { id, network, finish, downloads };
}
