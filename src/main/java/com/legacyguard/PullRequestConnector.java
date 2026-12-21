package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.util.Map;

/**
 * Opens a pull request (or merge request) that carries a patch, in a hosting service. The core knows only this
 * interface: the GitHub implementation is loaded by name when its module is installed and allowed
 * ({@link Capabilities#pullRequestConnector()}), so that a distribution can leave it out of its JAR entirely.
 */
public interface PullRequestConnector {
    /** Refused or failed request: status as an HTTP code, message safe to show (never the token). */
    class ConnectorException extends RuntimeException {
        public final int status;
        public ConnectorException(int status, String message) { super(message); this.status = status; }
    }

    Map<String,Object> open(Scan scan, String repository, String baseBranch, String mode, String token, boolean draft);
}
