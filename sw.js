/* Nextmon — Service Worker do PWA.
 *
 * Cache versionado e seguro:
 * - Precache só do shell (página, manifest e ícones).
 * - Navegação/HTML: network-first (jogo sempre atualizado; cache é só
 *   reserva pra abrir sem internet).
 * - Assets estáticos versionados (JS/CSS/imagens/fontes): 
 *   stale-while-revalidate.
 * - NUNCA cacheia dados: saves, ADM, senha, progresso ou qualquer
 *   chamada de API passam direto pra rede, sem tocar no cache.
 * - Ao atualizar, caches antigos são apagados na ativação; o progresso
 *   do jogador não fica no cache, então nada se perde.
 */
const CACHE_VERSION = "nextmon-pwa-v32";
const SHELL_CACHE = `${CACHE_VERSION}-shell`;
const ASSET_CACHE = `${CACHE_VERSION}-assets`;

const SHELL_URLS = [
  "./",
  "./index.html",
  "./manifest.webmanifest",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
  "./icons/icon-maskable-512.png",
  "./icons/icon-180.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) =>
      // Um arquivo faltando não pode derrubar a instalação inteira.
      Promise.allSettled(SHELL_URLS.map((url) => cache.add(url))),
    ),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((key) => key.startsWith("nextmon-") && !key.startsWith(CACHE_VERSION))
          .map((key) => caches.delete(key)),
      );
      await self.clients.claim();
    })(),
  );
});

// A página pede pra ativar a versão nova só depois que o jogador toca
// em "Atualizar" — nunca troca o jogo no meio de uma batalha.
self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") {
    self.skipWaiting();
  }
});

const STATIC_RE = /\.(?:js|css|png|jpe?g|webp|gif|svg|ico|woff2?|ttf)$/i;

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;

  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }
  // Só mesma origem; qualquer outra coisa vai direto pra rede.
  if (url.origin !== self.location.origin) return;

  // Dados do jogo (saves/ADM/API): rede sempre, cache nunca.
  const path = url.pathname;
  if (
    path.includes("/actions") ||
    path.includes("/api/") ||
    path.endsWith("/save") ||
    path.includes("adm")
  ) {
    return;
  }

  // Navegação: network-first com reserva offline do shell.
  if (request.mode === "navigate") {
    event.respondWith(
      (async () => {
        try {
          const fresh = await fetch(request);
          const cacheControl = fresh?.headers.get("cache-control") ?? "";
          if (fresh && fresh.status === 200 && !/no-store|private/i.test(cacheControl)) {
            const cache = await caches.open(SHELL_CACHE);
            cache.put("./index.html", fresh.clone()).catch(() => {});
          }
          return fresh;
        } catch {
          const cache = await caches.open(SHELL_CACHE);
          return (
            (await cache.match("./index.html")) ||
            (await cache.match("./")) ||
            Response.error()
          );
        }
      })(),
    );
    return;
  }

  // Assets estáticos: cache primeiro, atualiza em segundo plano.
  if (STATIC_RE.test(path) || path.includes("/assets/") || path.includes("/icons/")) {
    event.respondWith(
      (async () => {
        const cache = await caches.open(ASSET_CACHE);
        const cached = await cache.match(request);
        const network = fetch(request)
          .then((fresh) => {
            const cacheControl = fresh.headers.get("cache-control") ?? "";
            if (fresh && fresh.status === 200 && !/no-store|private/i.test(cacheControl)) {
              cache.put(request, fresh.clone()).catch(() => {});
            }
            return fresh;
          })
          .catch(() => null);
        if (cached) {
          event.waitUntil(network.catch(() => {}));
          return cached;
        }
        const fresh = await network;
        return fresh || Response.error();
      })(),
    );
  }
  // Todo o resto: comportamento padrão do navegador (rede).
});
