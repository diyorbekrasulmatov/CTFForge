import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, RotateCw } from "lucide-react";
import { Button, Panel } from "./ui/Primitives";

interface State {
  hasError: boolean;
}

export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  componentDidUpdate(prevProps: { resetKey?: string }) {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false });
    }
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Keep error handling silent to avoid leaking workspace state to browser consoles.
  }

  render() {
    if (this.state.hasError) {
      return (
        <Panel className="mx-auto my-12 max-w-md space-y-3 p-6 text-center">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full border border-rose-500/30 bg-rose-500/10 text-rose-300">
            <AlertTriangle className="h-5 w-5" />
          </div>
          <h2 className="text-sm font-semibold text-slate-100">View failed to render</h2>
          <p className="text-xs text-slate-400">
            An unexpected UI error occurred while rendering this module. You can retry loading the
            view without losing your session.
          </p>
          <div className="flex justify-center gap-2 pt-1">
            <Button
              type="button"
              variant="primary"
              onClick={() => this.setState({ hasError: false })}
            >
              <RotateCw className="h-3.5 w-3.5" />
              Retry View
            </Button>
          </div>
        </Panel>
      );
    }
    return this.props.children;
  }
}
