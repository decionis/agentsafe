package com.decionis.examples.payments;

import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** The service's API. It decides nothing: what reaches it, the gateway let through. */
@RestController
public class PaymentsController {
  private final PaymentLedger ledger;

  public PaymentsController(PaymentLedger ledger) {
    this.ledger = ledger;
  }

  @PostMapping("/payments")
  @ResponseStatus(HttpStatus.CREATED)
  public Payment pay(@RequestBody PaymentRequest request) {
    return ledger.record(request);
  }

  @GetMapping("/payments")
  public List<Payment> payments() {
    return ledger.all();
  }
}
