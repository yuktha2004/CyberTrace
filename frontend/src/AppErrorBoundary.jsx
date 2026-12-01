import { Component } from "react";

export default class AppErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) {
      return this.props.children;
    }

    return (
      <section className="ct-error-boundary" role="alert">
        <div className="ct-error-symbol">!</div>

        <h2>Unable to load this workspace</h2>

        <p>
          CyberTrace encountered an unexpected display error.
          Reload the page to try again.
        </p>

        <button
          type="button"
          onClick={() => window.location.reload()}
        >
          Reload CyberTrace
        </button>

        <small>
          Unsaved form entries may be lost when reloading.
        </small>
      </section>
    );
  }
}
