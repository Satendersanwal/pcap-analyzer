// Tiny hash router: "#/" upload page, "#/a/<id>/<tab>?filters" analysis page.
// Hash routing means the backend only has to serve index.html, no server-side routes.

export interface Route { analysisId: string | null; tab: string; params: URLSearchParams }

export function parseHash(): Route {
  const [path, query = ""] = window.location.hash.replace(/^#/, "").split("?");
  const parts = path.split("/").filter(Boolean);
  if (parts[0] === "a" && parts[1]) {
    return { analysisId: parts[1], tab: parts[2] || "overview", params: new URLSearchParams(query) };
  }
  return { analysisId: null, tab: "", params: new URLSearchParams() };
}

export function navigate(analysisId: string | null, tab = "overview", params: Record<string, string> = {}) {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
  window.location.hash = analysisId ? `/a/${analysisId}/${tab}${qs ? `?${qs}` : ""}` : "/";
}
