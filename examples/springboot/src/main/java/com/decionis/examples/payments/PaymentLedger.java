package com.decionis.examples.payments;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.springframework.stereotype.Component;

/** The payments made, in memory: what a test counts to know what really ran. */
@Component
public class PaymentLedger {
  private final List<Payment> payments = new CopyOnWriteArrayList<>();

  public Payment record(PaymentRequest request) {
    Payment payment = new Payment(UUID.randomUUID().toString(), request.amountMinor(), request.reference());
    payments.add(payment);
    return payment;
  }

  public List<Payment> all() {
    return List.copyOf(payments);
  }

  public long countFor(String reference) {
    return payments.stream().filter(payment -> payment.reference().equals(reference)).count();
  }
}
