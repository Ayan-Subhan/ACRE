import { lazy, Suspense, useEffect } from "react";
import { Route, Routes, useLocation } from "react-router-dom";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import Home from "./pages/Home";
import { startSmooth } from "./motion/smooth";

const Dashboard = lazy(() => import("./pages/Dashboard"));

export default function App() {
  const { pathname } = useLocation();
  useEffect(() => {
    startSmooth();
  }, []);
  useEffect(() => {
    requestAnimationFrame(() => ScrollTrigger.refresh());
  }, [pathname]);
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route
        path="/dashboard"
        element={
          <Suspense fallback={<div className="dash" />}>
            <Dashboard />
          </Suspense>
        }
      />
      <Route path="*" element={<Home />} />
    </Routes>
  );
}
