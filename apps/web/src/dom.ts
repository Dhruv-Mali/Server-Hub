/** Returns true when a click originated inside an interactive control inside a clickable card/row. */
export function isInteractiveClickTarget(target: EventTarget | null): boolean {
  return (
    target instanceof HTMLElement &&
    Boolean(target.closest('a, button, input, select, option, textarea, label'))
  );
}
