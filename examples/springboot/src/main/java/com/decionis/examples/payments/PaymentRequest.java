package com.decionis.examples.payments;

/** What a caller asks the service to pay. */
public record PaymentRequest(long amountMinor, String reference) {}
