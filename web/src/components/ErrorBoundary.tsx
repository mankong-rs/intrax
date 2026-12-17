import { CircleAlert } from "lucide-react";
import { Component, type ErrorInfo, type ReactNode } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("dashboard error", error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="m-6">
          <Alert variant="destructive">
            <CircleAlert className="h-4 w-4" />
            <AlertTitle>页面渲染出错</AlertTitle>
            <AlertDescription>{this.state.error.message}</AlertDescription>
          </Alert>
        </div>
      );
    }
    return this.props.children;
  }
}
