package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The checkout and portal pages go to the platform browser: only an https page the gateway names is handed on. */
class BillingTest {
  private StandInGateway gateway;
  private Billing billing;

  @BeforeEach
  void login() throws Exception {
    gateway = new StandInGateway();
    Client client = new Client(gateway.url());
    byte[] seed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    client.register("billingtest", "a@example.com", "laptop", seed).get(30, TimeUnit.SECONDS);
    billing = new Billing(gateway.url(), client.login("billingtest", seed).get(30, TimeUnit.SECONDS));
  }

  @AfterEach
  void stopGateway() {
    gateway.stop();
  }

  @Test
  void handsOnAnHttpsPage() throws Exception {
    gateway.billingUrl = "https://checkout.stripe.com/c/pay/cs_1";
    assertEquals("https://checkout.stripe.com/c/pay/cs_1", billing.createCheckout("core").get(30, TimeUnit.SECONDS));
    assertEquals("https://checkout.stripe.com/c/pay/cs_1", billing.createPortal().get(30, TimeUnit.SECONDS));
  }

  @Test
  void refusesAPageThatIsNotHttps() {
    Object[] unsafe = {
      "javascript:alert(1)", "JavaScript:alert(1)", "java\tscript:alert(1)", "data:text/html,<script>alert(1)</script>",
      "intent://scan/#Intent;scheme=zxing;end", "file:///etc/passwd", "http://checkout.stripe.com/c/1", "//evil.test/x",
      "https:", "https:///nohost", "not a url", "", 42L
    };
    for (Object url : unsafe) {
      gateway.billingUrl = url;
      ExecutionException e = assertThrows(ExecutionException.class, () -> billing.createPortal().get(30, TimeUnit.SECONDS));
      assertTrue(e.getCause() instanceof CodedException && e.getCause().getMessage().contains("not an https url"), String.valueOf(url));
    }
  }
}
