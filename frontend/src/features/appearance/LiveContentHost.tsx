import {
  createContext,
  useContext,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";

interface LiveContentHostContextValue {
  portalContainer: HTMLDivElement;
  parkingContainer: HTMLDivElement | null;
}

const LiveContentHostContext = createContext<LiveContentHostContextValue | null>(null);

/**
 * Mounts all active CTFForge feature views into ONE persistent DOM element via
 * React createPortal. When the user switches interfaces (or temporarily collapses/minimizes
 * an interface workspace slot), `LiveContentSlot` synchronously reparents that single
 * DOM container without ever unmounting React subtrees, losing form/scroll state,
 * or aborting in-flight API requests / job EventSource polling.
 */
export function LiveContentHostProvider({
  content,
  children,
}: {
  content: ReactNode;
  children: ReactNode;
}) {
  const [portalContainer] = useState<HTMLDivElement>(() => {
    const el = document.createElement("div");
    el.className = "ctf-live-content-host min-w-0 w-full";
    el.dataset.liveContentHost = "true";
    return el;
  });

  const parkingRef = useRef<HTMLDivElement | null>(null);
  const [parkingContainer, setParkingContainer] = useState<HTMLDivElement | null>(null);

  useLayoutEffect(() => {
    const park = parkingRef.current;
    setParkingContainer(park);
    if (park && !portalContainer.parentElement) {
      park.appendChild(portalContainer);
    }
    return () => {
      portalContainer.remove();
    };
  }, [portalContainer]);

  const value = useMemo<LiveContentHostContextValue>(
    () => ({ portalContainer, parkingContainer }),
    [portalContainer, parkingContainer],
  );

  return (
    <LiveContentHostContext.Provider value={value}>
      <div ref={parkingRef} hidden aria-hidden="true" data-testid="live-content-parking" />
      {children}
      {createPortal(content, portalContainer)}
    </LiveContentHostContext.Provider>
  );
}

/**
 * Renders the single persistent feature-view subtree inside the current interface shell.
 */
export function LiveContentSlot({ className = "" }: { className?: string }) {
  const ctx = useContext(LiveContentHostContext);
  const slotRef = useRef<HTMLDivElement | null>(null);

  useLayoutEffect(() => {
    if (!ctx) return;
    const slot = slotRef.current;
    if (!slot) return;
    if (ctx.portalContainer.parentElement !== slot) {
      slot.appendChild(ctx.portalContainer);
    }
    return () => {
      if (ctx.portalContainer.parentElement === slot && ctx.parkingContainer) {
        ctx.parkingContainer.appendChild(ctx.portalContainer);
      }
    };
  }, [ctx]);

  return <div ref={slotRef} data-testid="live-content-slot" className={className} />;
}
