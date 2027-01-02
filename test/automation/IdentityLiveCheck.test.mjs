import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isPersonForGateway } from "../../scripts/livecheck/LiveGateway.mjs";

const audience = "https://gateway.example";

describe("the live identity check", () => {
  it("sends the gateway a person's token that is made for it", () => {
    assert.equal(isPersonForGateway({ audience, signIn: { clientId: "app" } }), true);
    assert.equal(isPersonForGateway({ audience, signIn: { clientId: "app", audience } }), true);
  });

  it("does not send one made for another API, or when nobody signs in", () => {
    const signIn = { clientId: "app", audience: "https://planner.example" };
    assert.equal(isPersonForGateway({ audience, signIn }), false);
    assert.equal(isPersonForGateway({ audience }), false);
  });
});
