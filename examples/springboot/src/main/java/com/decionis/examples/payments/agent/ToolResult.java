package com.decionis.examples.payments.agent;

import java.util.List;

/**
 * What a tool call came to, in the terms a model can act on: the gateway's state, whether the
 * payment ran, the hold to ask a person about, and whether trying again could ever help.
 */
public record ToolResult(
    String state, boolean executed, String holdId, List<String> reasonCodes, boolean retry) {
  /** One sentence for the model. */
  public String forModel() {
    if (executed) return "Paid.";
    if (holdId != null) {
      return "Not paid yet: a person must approve it (hold " + holdId
          + "). Do not retry; once approved it runs once.";
    }
    return "Not paid: " + state + " " + reasonCodes + (retry ? ". It may be tried again later." : ". Do not retry.");
  }
}
