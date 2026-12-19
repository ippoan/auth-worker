import { describe, it, expect } from "vitest";
import { renderAdminSsoPage } from "../../src/lib/admin-html";

describe("renderAdminSsoPage", () => {
  it("returns a string", () => {
    const result = renderAdminSsoPage();
    expect(typeof result).toBe("string");
  });

  it("contains DOCTYPE html", () => {
    const result = renderAdminSsoPage();
    expect(result).toContain("<!DOCTYPE html>");
  });

  it("handles empty frontendOrigins", () => {
    const result = renderAdminSsoPage([]);
    expect(typeof result).toBe("string");
    expect(result.length).toBeGreaterThan(0);
  });

  it("includes frontendOrigins data", () => {
    const result = renderAdminSsoPage(["https://app1.example.com", "https://app2.example.com"]);
    expect(result).toContain("app1.example.com");
  });

  it("defaults back link href to /top", () => {
    const result = renderAdminSsoPage([]);
    expect(result).toContain('href="/top" class="back-link"');
  });

  it("uses backUrl in back link href", () => {
    const result = renderAdminSsoPage([], "https://app1.example.com");
    expect(result).toContain('href="https://app1.example.com" class="back-link"');
  });

  it("has separate fields for the Client Secret and the Bot Secret, and sends both", () => {
    const result = renderAdminSsoPage();
    expect(result).toContain('<label for="bot-clientSecret">Client Secret</label>');
    expect(result).toContain('<label for="bot-botSecret">Bot Secret</label>');
    expect(result).toContain("botSecret: document.getElementById('bot-botSecret').value");
  });
});
