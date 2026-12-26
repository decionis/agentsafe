package com.decionis.examples.payments;

/** One payment, as the service records it. Amounts are in minor units: 10000 is 100.00. */
public record Payment(String id, long amountMinor, String reference) {}
