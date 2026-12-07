import { Component, ErrorInfo, ReactNode } from 'react';
import { AlertOctagon, RotateCcw } from 'lucide-react';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('Uncaught error caught by ErrorBoundary:', error, errorInfo);
  }

  public handleReset = () => {
    this.setState({ hasError: false, error: null });
    window.location.reload();
  };

  public render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#060913] text-slate-100 flex flex-col items-center justify-center p-6 text-center">
          <div className="p-4 rounded-2xl bg-red-950/40 border border-red-800/80 max-w-lg w-full space-y-4 shadow-2xl">
            <div className="flex items-center justify-center">
              <div className="p-3 rounded-xl bg-red-900/30 text-red-400">
                <AlertOctagon className="w-8 h-8" />
              </div>
            </div>

            <div>
              <h2 className="text-lg font-bold text-white tracking-wide">
                SOC Interface Rendering Interruption
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                A client-side rendering exception was captured.
              </p>
            </div>

            {this.state.error && (
              <div className="p-3 rounded-lg bg-black/60 border border-slate-800 text-left font-mono text-[11px] text-red-300 break-all max-h-36 overflow-y-auto">
                {this.state.error.message || 'Unknown render error'}
              </div>
            )}

            <button
              onClick={this.handleReset}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-colors"
            >
              <RotateCcw className="w-4 h-4" />
              Reload Interface
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
