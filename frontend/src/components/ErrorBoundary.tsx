import { Component, type ErrorInfo, type ReactNode } from "react";

export interface ErrorBoundaryProps {
  children: ReactNode;
  sectionName?: string;
  resetKey?: string | number | null;
  compact?: boolean;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

function summarizeError(error: Error | null): string {
  if (!error) return "An unexpected rendering error occurred.";
  const name = error.name && error.name !== "Error" ? `${error.name}: ` : "";
  const message = error.message?.trim() || "Unexpected error";
  const combined = `${name}${message}`;
  return combined.length > 320 ? `${combined.slice(0, 317)}...` : combined;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = {
    hasError: false,
    error: null,
  };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      error,
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    const label = this.props.sectionName || "Dashboard";
    console.error(`[ErrorBoundary:${label}]`, error, info.componentStack);
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (
      this.state.hasError &&
      prevProps.resetKey !== this.props.resetKey
    ) {
      this.setState({ hasError: false, error: null });
    }
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, error: null });
    this.props.onReset?.();
  };

  private handleReload = (): void => {
    window.location.reload();
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const section = this.props.sectionName || "this panel";
    const summary = summarizeError(this.state.error);

    if (this.props.compact) {
      return (
        <div
          role="alert"
          className="bg-[var(--card)] border border-[var(--error)]/40 rounded-lg p-4 space-y-3"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2">
                <span className="inline-block w-2 h-2 rounded-full bg-[var(--error)] shrink-0" />
                <h2 className="text-xs font-semibold text-[var(--fg)]">
                  Unable to render {section}
                </h2>
              </div>
              <p className="text-xs text-[var(--muted)]">
                The rest of the dashboard is still available. Reset this panel or reload the page to recover.
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={this.handleReset}
                className="text-xs px-2.5 py-1 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
              >
                Reset
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="text-xs px-2.5 py-1 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--fg)] transition cursor-pointer"
              >
                Reload
              </button>
            </div>
          </div>
          <pre className="p-2.5 rounded-md bg-[var(--bg)] border border-[var(--border)] mono text-xs text-[var(--error)] whitespace-pre-wrap break-words overflow-x-auto">
            {summary}
          </pre>
        </div>
      );
    }

    return (
      <div
        role="alert"
        className="min-h-[16rem] flex items-center justify-center p-4"
      >
        <div className="w-full max-w-lg bg-[var(--card)] border border-[var(--error)]/40 rounded-xl p-5 space-y-4 shadow-lg">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="inline-block w-2 h-2 rounded-full bg-[var(--error)] shrink-0" />
              <h2 className="text-sm font-semibold text-[var(--fg)]">
                Unable to render {section}
              </h2>
            </div>
            <p className="text-xs text-[var(--muted)]">
              An unexpected error interrupted this view. You can reset the panel or reload the page.
            </p>
          </div>

          <pre className="p-3 rounded-lg bg-[var(--bg)] border border-[var(--border)] mono text-xs text-[var(--error)] whitespace-pre-wrap break-words overflow-x-auto">
            {summary}
          </pre>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={this.handleReset}
              className="text-xs px-3.5 py-1.5 rounded-md bg-[var(--primary)] text-[var(--primary-fg)] font-medium hover:opacity-90 transition cursor-pointer"
            >
              Reset Panel
            </button>
            <button
              type="button"
              onClick={this.handleReload}
              className="text-xs px-3.5 py-1.5 rounded-md bg-[var(--bg)] border border-[var(--border)] hover:border-[var(--primary)] text-[var(--fg)] transition cursor-pointer"
            >
              Reload Page
            </button>
          </div>
        </div>
      </div>
    );
  }
}
