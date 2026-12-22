// -----------------------------------------------------------------------------
// File: app/lib/tagspaceEdit.ts
// Writing the data model from inside the app: the payloads, and the rules.
//
// ⚠ PLATFORM FILE — refreshed on every edge start.
//
// The pure rules that decide whether a column change is legal, readable (and
// tested) without rendering anything. The seeded data-model page mounts the
// console's own editor (TagSpacePage from @datumspace/components); a page of the
// app's own that edits columns builds its payloads and checks here.
//
// THE MODEL HAS TWO WRITERS BY DESIGN: these messages, and the `datum/` files in
// the app repo. The edge writes the container file back whenever a tag changes
// here, so a UI edit still lands in the repo and stays reviewable in a diff.
// -----------------------------------------------------------------------------

/** Data types a column may take. Matches what the DDL layer maps. */
export const COLUMN_DATA_TYPES = ["String", "Int", "Float", "Bool", "DateTime", "JSON"] as const;
export type ColumnDataType = (typeof COLUMN_DATA_TYPES)[number];

/** What the form collects for a new or edited column. */
export interface ColumnDraft {
  name: string;
  alias?: string;
  data_type: ColumnDataType;
  description?: string;
  is_primary_key?: boolean;
  is_required?: boolean;
  is_unique?: boolean;
  is_indexed?: boolean;
}

/** An existing column, as the catalogue returns it. */
export interface ExistingColumn {
  xuid: string;
  name: string;
}

/**
 * Why a draft cannot be saved, or "" when it can.
 *
 * Every rule here is one the edge would ALSO refuse — this is a faster, clearer
 * refusal, never a different one. A check the edge does not make would let the
 * UI forbid something the file route permits, which is how two writers of one
 * model start disagreeing.
 */
export function validateColumnDraft(
  draft: ColumnDraft,
  siblings: ExistingColumn[],
  tablespaceType: string,
  editingXUID?: string,
): string {
  const name = draft.name.trim();
  if (!name) return "A column needs a name.";

  // The alias is the row key and the basis of the physical column, so it has to
  // be an identifier. Left to the edge this surfaces much later, as a DDL error.
  const alias = (draft.alias || name).trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(alias)) {
    return `"${alias}" cannot be a column name — use letters, digits and underscores, starting with a letter or underscore.`;
  }

  const clash = siblings.find(
    (s) => s.name.toLowerCase() === alias.toLowerCase() && s.xuid !== editingXUID,
  );
  if (clash) return `This TableSpace already has a column called "${clash.name}".`;

  // A primary key is only meaningful where rows are addressable and mutable.
  // Accepting it elsewhere is the "stored, never honoured" shape: the metadata
  // says PK, nothing enforces it, and an edit later matches rows on a column
  // with no uniqueness behind it.
  if (draft.is_primary_key && tablespaceType !== "records" && tablespaceType !== "graph") {
    return `A primary key only means something on a records or graph TableSpace; this one is ${tablespaceType || "untyped"}.`;
  }

  return "";
}

/**
 * The tag payload for tagspace_create_tags.
 *
 * ⚠ NEVER send an xuid. Identity is minted by the platform so the same
 * declaration yields the same tag on every edge; inventing one risks colliding
 * with a tag that already exists.
 */
export function buildCreateTagPayload(
  draft: ColumnDraft,
  tablespaceXUID: string,
): Record<string, unknown> {
  const name = draft.name.trim();
  const tag: Record<string, unknown> = {
    name,
    alias: (draft.alias || name).trim(),
    // The unified value-carrying type. A column fed by a connection becomes a
    // connection_tag when its source is wired — a separate step.
    tag_type: "variable_tag",
    data_type: draft.data_type,
    tablespace_xuid: tablespaceXUID,
    parent_xuid: tablespaceXUID,
  };
  if (draft.description?.trim()) tag.description = draft.description.trim();
  if (draft.is_primary_key) tag.is_primary_key = true;
  if (draft.is_required) tag.is_required = true;
  if (draft.is_unique) tag.is_unique = true;
  if (draft.is_indexed) tag.is_indexed = true;
  return tag;
}

/** The tag payload for tagspace_edit_tags — must carry the xuid. */
export function buildEditTagPayload(
  draft: ColumnDraft,
  xuid: string,
  tablespaceXUID: string,
): Record<string, unknown> {
  return { ...buildCreateTagPayload(draft, tablespaceXUID), xuid };
}

/**
 * Turn a write failure into something a person can act on.
 *
 * A NATS permissions violation means "you need EditApp", a refusal from the
 * edge means "the change itself is not allowed". Showing either as a bare error
 * string sends people to the wrong remedy — the same taxonomy the licensing
 * code spells out over four sentinels.
 */
export function classifyWriteError(message: string): "forbidden" | "refused" {
  return /permission|not authorized|unauthorized|authorization/i.test(message) ? "forbidden" : "refused";
}

/**
 * Deleting a column is deliberately NOT offered in THIS small panel.
 *
 * It destroys data: dropping a column drops every value in it, and git does not
 * carry rows — so there is no undo anywhere. The Data Model page (the full
 * editor, which is what the app mounts now) does offer delete, routed through
 * this app's own `.edit` subject (AppNode checks the caller and that the tag is
 * this app's), behind a confirm that says exactly that. This panel keeps
 * pointing at the repo route, where the change lands in a reviewable diff.
 */
export const DELETE_COLUMN_GUIDANCE =
  "Removing a column drops every value stored in it, and git does not carry rows. " +
  "Do it in the app repo — `datum.mjs remove-column`, review the diff, then apply — " +
  "so the change is one somebody approved.";
