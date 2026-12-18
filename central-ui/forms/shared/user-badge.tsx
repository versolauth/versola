import { Show } from 'solid-js';

/** Who a page is about: an avatar with their initial, their name, and their masked email or phone under it. */
export type BadgeUser = { name?: string; identifier?: string };

// The first line is the name when there is one; a user known only by their email or phone is shown by that alone.
export function UserBadge(props: { user?: BadgeUser }) {
  const title = () => props.user?.name || props.user?.identifier || '';
  const initial = () => Array.from(title().trim().replace(/^\+/, ''))[0]?.toLocaleUpperCase() ?? '';
  return (
    <Show when={title()}>
      <div class="user-badge">
        <span class="user-badge-avatar" aria-hidden="true">{initial()}</span>
        <span class="user-badge-text">
          <span class="user-badge-name" title={title()}>{title()}</span>
          <Show when={props.user?.name && props.user?.identifier}>
            <span class="user-badge-identifier" title={props.user!.identifier}>{props.user!.identifier}</span>
          </Show>
        </span>
      </div>
    </Show>
  );
}
