export const demo =
  import.meta.env.VITE_USE_MOCK_API === 'true' ||
  (import.meta.env.VITE_USE_MOCK_API !== 'false' &&
    (import.meta.env.MODE === 'demo' || import.meta.env.DEV));
