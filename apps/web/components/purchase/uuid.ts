const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Whether a value from the URL is a UUID, before it is sent as a filter (else `422`). */
export function isUuid(value: string): boolean {
  return UUID.test(value);
}
