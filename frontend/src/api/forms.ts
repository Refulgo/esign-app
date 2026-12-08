import * as FormService from "../../bindings/github.com/Refulgo/esign-app/internal/services/formservice";
import type { Design, Field, NewField, Option, Widget } from "../../bindings/github.com/Refulgo/esign-app/internal/forms/models";

export type { Design as FormDesign, Field as FormField, NewField as NewFormField, Option as FormOption, Widget as FormWidget };

/** A document's form: its fillable fields, filled in as part of its unsaved state (⌘S writes it). */
export const forms = {
  fields: async (docId: string) => (await FormService.Fields(docId)) ?? [],
  /** Gives the named fields these values (text, an option's value, a check box's on state or "Off"). */
  fill: (docId: string, values: Record<string, string>) => FormService.Fill(docId, values),
  /** Adds and removes fields (unsigned documents only). */
  change: (docId: string, design: Design) => FormService.Change(docId, design),
};
