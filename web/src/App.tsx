import { lazy, Suspense, useEffect } from "react";
import { Footer, Nav, ROUTES } from "./components/Layout";
import { ButtonLink, Skeleton } from "./components/ui";
import { usePath } from "./lib/hooks";
import Landing from "./pages/Landing";

// The landing loads first; the other sections are split into their own chunks.
const Explore = lazy(() => import("./pages/Explore"));
const Playground = lazy(() => import("./pages/Playground"));
const HowItWorks = lazy(() => import("./pages/HowItWorks"));
const Compare = lazy(() => import("./pages/Compare"));

const PAGES: Record<string, React.ComponentType> = {
  "/": Landing,
  "/explorar": Explore,
  "/playground": Playground,
  "/como-funciona": HowItWorks,
  "/comparar": Compare,
};

function NotFound() {
  return (
    <main className="page not-found">
      <div className="eyebrow">404</div>
      <h1 className="title-1">Esta página no está escondida, no existe.</h1>
      <ButtonLink href="/">Volver al inicio</ButtonLink>
    </main>
  );
}

export default function App() {
  const path = usePath();
  const Page = PAGES[path] ?? NotFound;
  const title = ROUTES.find((r) => r.path === path)?.label;

  useEffect(() => {
    document.title = title && path !== "/" ? `${title} · Estego AES` : "Estego AES · esteganografía con AES";
  }, [path, title]);

  return (
    <>
      <a href="#contenido" className="skip-link">
        Saltar al contenido
      </a>
      <Nav />
      <div id="contenido" className="route" key={path}>
        <Suspense fallback={<div className="page" style={{ paddingTop: 140 }}><Skeleton height={480} /></div>}>
          <Page />
        </Suspense>
      </div>
      <Footer />
    </>
  );
}
