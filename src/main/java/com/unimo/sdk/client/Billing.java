package com.unimo.sdk.client;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Json;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * Port of {@code sdk/ts/src_ts/client/Billing.ts} — the Stripe-backed subscription surface.
 * {@code listPlans} is the public catalog; the rest are bearer-authed and inherit the vault's
 * single-attempt 401→reauth retry (via {@link VaultController#invokeAuthed}). The current plan, its
 * limits and what is used of them are {@link Account#quota}, read anew when a {@code vault:event}
 * frame of kind {@code subscription_changed} says the plan changed.
 */
public final class Billing {
  private final String serviceUrl;
  private final VaultController vault;

  public Billing(String serviceUrl, VaultController vault) {
    this.serviceUrl = serviceUrl.replaceAll("/+$", "");
    this.vault = vault;
  }

  /** Public plan catalog: per plan {@code id}, {@code name}, {@code interval}, {@code intervalCount}
   *  and, while the gateway can reach Stripe, {@code amount} (minor units) and {@code currency}. */
  @SuppressWarnings("unchecked")
  public CompletableFuture<List<Object>> listPlans() {
    return ApiClient.makeRequest("GET", serviceUrl + "/api/billing/plans", null)
        .thenApply(
            b -> {
              if (!Boolean.TRUE.equals(b.get("ok"))) throw new CodedException("listPlans failed", "BILLING_FAILED");
              return (List<Object>) b.get("plans");
            });
  }

  /** Start a Checkout session → Stripe-hosted URL (open via the platform browser). */
  public CompletableFuture<String> createCheckout(String planId) {
    return vault
        .invokeAuthed("POST", "/api/billing/checkout", Json.obj("planId", planId))
        .thenApply(resp -> requireUrl(resp, "createCheckout"));
  }

  /** Open the Stripe Billing Portal (cancel / change plan / update card). */
  public CompletableFuture<String> createPortal() {
    return vault.invokeAuthed("POST", "/api/billing/portal", Json.obj()).thenApply(resp -> requireUrl(resp, "createPortal"));
  }

  private static String requireUrl(ApiClient.ApiResponse resp, String op) {
    Map<String, Object> b = resp.jsonObject();
    if (!resp.ok() || !Boolean.TRUE.equals(b.get("ok")) || b.get("url") == null) {
      throw new CodedException(op + " failed: " + resp.status + " " + b.get("error"), "BILLING_FAILED");
    }
    return (String) b.get("url");
  }
}
