import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { expect, test } from "vitest";
import Select from "./components/Select";

const OPTIONS = [["", "toutes"], ["run", "lancements"], ["scope", "cadrage"], ["settings", "réglages"]] as const;

function Harness() {
  const [value, setValue] = useState<string>("");
  return <><Select label="Action" value={value} options={OPTIONS} onChange={setValue} /><output>{value || "-"}</output></>;
}

test("the dropdown reads and works like a select, from the keyboard and the mouse", () => {
  render(<Harness />);
  const pill = screen.getByRole("combobox", { name: "Action toutes" });
  expect(pill.getAttribute("aria-expanded")).toBe("false");

  fireEvent.keyDown(pill, { key: "ArrowDown" });
  expect(screen.getByRole("option", { name: "toutes" }).getAttribute("aria-selected")).toBe("true");
  fireEvent.keyDown(pill, { key: "ArrowDown" });
  fireEvent.keyDown(pill, { key: "Enter" });
  expect(screen.getByText("run")).toBeTruthy();
  expect(screen.queryByRole("listbox")).toBeNull();

  // A letter jumps to the next option starting with it; Escape closes without changing anything.
  fireEvent.keyDown(pill, { key: " " });
  fireEvent.keyDown(pill, { key: "r" });
  expect(pill.getAttribute("aria-activedescendant")).toBe(screen.getByRole("option", { name: "réglages" }).id);
  fireEvent.keyDown(pill, { key: "Escape" });
  expect(screen.getByText("run")).toBeTruthy();

  fireEvent.click(pill);
  fireEvent.click(screen.getByRole("option", { name: "cadrage" }));
  expect(screen.getByText("scope")).toBeTruthy();
  expect(screen.getByRole("combobox", { name: "Action cadrage" })).toBeTruthy();
});
