import { createSignal, createUniqueId, For, onCleanup, onMount, Show, type JSX } from 'solid-js';

export type MenuItem = { label: string; onSelect: () => void; disabled?: boolean };

// A button that opens a menu of actions (the ARIA "menu button" pattern): Enter, Space or the arrows open it
// with the first item focused; the arrows, Home and End move, Enter or Space runs the item, Escape closes and
// returns to the button, Tab leaves. A sibling of `Listbox`, which picks a value where this runs an action;
// the popover is drawn by the same `.locale-options` / `.locale-option` rules.
export function ActionMenu(props: {
  items: MenuItem[];
  /** The trigger's accessible name: its content is an icon. */
  label: string;
  /** Classes of the trigger button. */
  triggerClass: string;
  children: JSX.Element;
}) {
  const [open, setOpen] = createSignal(false);
  const listId = createUniqueId();
  let root!: HTMLDivElement;
  let trigger!: HTMLButtonElement;
  let list: HTMLUListElement | undefined;

  const options = () => Array.from(list?.querySelectorAll<HTMLElement>('[role="menuitem"]:not([aria-disabled="true"])') ?? []);
  const focusOption = (index: number) => {
    const all = options();
    all[(index + all.length) % all.length]?.focus();
  };
  const show = (index = 0) => {
    setOpen(true);
    queueMicrotask(() => {
      focusOption(index);
      // Inside a box that scrolls (the account page on a phone) a menu under the last row opens below its edge.
      list?.scrollIntoView({ block: 'nearest' });
    });
  };
  const close = (returnFocus: boolean) => {
    setOpen(false);
    if (returnFocus) trigger.focus();
  };
  const run = (item: MenuItem) => {
    if (item.disabled) return;
    close(true);
    item.onSelect();
  };

  const onTriggerKey = (e: KeyboardEvent) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); show(0); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); show(-1); }
    else if (e.key === 'Escape' && open()) { e.preventDefault(); close(false); }
  };
  const onItemKey = (e: KeyboardEvent, item: MenuItem) => {
    const index = options().indexOf(e.currentTarget as HTMLElement);
    switch (e.key) {
      case 'ArrowDown': focusOption(index + 1); break;
      case 'ArrowUp': focusOption(index - 1); break;
      case 'Home': focusOption(0); break;
      case 'End': focusOption(-1); break;
      case 'Enter': case ' ': run(item); break;
      case 'Escape': close(true); break;
      case 'Tab': close(false); return;
      default: return;
    }
    e.preventDefault();
  };

  const outside = (e: Event) => { if (!root.contains(e.target as Node)) setOpen(false); };
  onMount(() => document.addEventListener('click', outside));
  onCleanup(() => document.removeEventListener('click', outside));

  return (
    <div class="locale-dropdown" ref={root}>
      <button
        type="button"
        class={props.triggerClass}
        ref={trigger}
        aria-label={props.label}
        aria-haspopup="menu"
        aria-expanded={open()}
        aria-controls={open() ? listId : undefined}
        onClick={() => (open() ? close(false) : show())}
        onKeyDown={onTriggerKey}
      >
        {props.children}
      </button>
      <Show when={open()}>
        <ul class="locale-options" id={listId} role="menu" ref={list} aria-label={props.label}>
          <For each={props.items}>
            {(item) => (
              <li
                role="menuitem"
                tabindex="-1"
                class="locale-option"
                aria-disabled={item.disabled ? 'true' : undefined}
                onClick={() => run(item)}
                onKeyDown={(e) => onItemKey(e, item)}
              >
                {item.label}
              </li>
            )}
          </For>
        </ul>
      </Show>
    </div>
  );
}
