import { Component, ErrorInfo, ReactNode } from 'react';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || 'An unexpected interface error occurred.' };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('ErrorBoundary caught error:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-slate-950 p-6">
          <div className="max-w-lg w-full border border-red-200 dark:border-red-900 bg-white dark:bg-slate-900 rounded-md p-6 space-y-4">
            <h1 className="text-lg font-semibold text-red-700 dark:text-red-400">
              Application Error Caught
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-300 font-mono break-all">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, message: '' })}
              className="px-4 py-2 text-sm font-medium bg-blue-700 text-white rounded hover:bg-blue-800"
            >
              Recover Interface
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
