import * as Dialog from '@radix-ui/react-dialog';
import { Check, ChevronDown, Copy, Search, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { cn } from '@/lib/utils';

export function Modal({
  title,
  close,
  children,
  drawer = false,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
  drawer?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Dialog.Root
      open
      onOpenChange={(v) => {
        if (!v) close();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content aria-describedby={undefined} className={drawer ? 'drawer' : 'modal'}>
          <div className={drawer ? 'sr-only' : 'spread'}>
            <Dialog.Title asChild>
              <h2>{title}</h2>
            </Dialog.Title>
            <Dialog.Close className="icon" aria-label={t('common.close')}>
              <X size={16} />
            </Dialog.Close>
          </div>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function State({
  loading,
  error,
  empty,
}: {
  loading?: boolean;
  error?: unknown;
  empty?: boolean;
}) {
  const { t } = useTranslation();
  if (error)
    return (
      <div className="message danger" role="alert">
        {t('desk.requestError')}
      </div>
    );
  if (loading)
    return (
      <div className="loading empty" role="status">
        {t('common.loading')}
      </div>
    );
  return empty ? <div className="empty">{t('common.empty')}</div> : null;
}

/** Copy-to-clipboard affordance. Shows a brief check on success. */
export function CopyButton({ value }: { value: string }) {
  const { t } = useTranslation();
  const [ok, setOk] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <button
      type="button"
      className={cn('copy-btn', ok && 'ok')}
      title={ok ? t('common.copied') : t('common.copy')}
      aria-label={ok ? t('common.copied') : `${t('common.copy')}: ${value}`}
      onClick={(e) => {
        e.stopPropagation();
        e.preventDefault();
        void navigator.clipboard?.writeText(value).then(() => {
          setOk(true);
          clearTimeout(timer.current);
          timer.current = setTimeout(() => setOk(false), 1200);
        });
      }}
    >
      {ok ? <Check size={12} /> : <Copy size={12} />}
    </button>
  );
}

/**
 * Single-line truncated value (keeps long URLs/IDs/timestamps from wrapping
 * into tall columns). Full value stays reachable via title tooltip + optional
 * copy button.
 */
export function Truncate({
  value,
  className,
  title,
  copy = false,
}: {
  value: string;
  className?: string;
  title?: string;
  copy?: boolean;
}) {
  const span = (
    <span className={cn('cell-ellipsis', className)} title={title ?? value}>
      {value}
    </span>
  );
  if (!copy) return span;
  return (
    <span className="cell-copy">
      {span}
      <CopyButton value={value} />
    </span>
  );
}

/**
 * Searchable single-select built on a native <datalist> — accessible,
 * offline-safe (no extra deps), and keyboard friendly. Options carry a stable
 * id and a human label; the typed text filters the label list.
 */
export function SearchSelect({
  value,
  onChange,
  options,
  id,
  placeholder,
  disabled,
  className,
  testId,
}: {
  value: string;
  onChange: (id: string) => void;
  options: { id: string; label: string }[];
  id: string;
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  testId?: string;
}) {
  const listId = `${id}-options`;
  const labelFor = (v: string) => options.find((o) => o.id === v)?.label ?? '';
  const [text, setText] = useState(labelFor(value));
  useEffect(() => setText(labelFor(value)), [value, options.length]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className={cn('search-select', className)}>
      <Search size={14} aria-hidden />
      <input
        id={id}
        list={listId}
        value={text}
        disabled={disabled}
        placeholder={placeholder}
        aria-label={placeholder}
        autoComplete="off"
        data-testid={testId}
        onChange={(e) => {
          const v = e.target.value;
          setText(v);
          const hit = options.find((o) => o.label === v);
          if (hit) onChange(hit.id);
          else if (v === '') onChange('');
        }}
      />
      <datalist id={listId}>
        {options.map((o) => (
          <option key={o.id} value={o.label} />
        ))}
      </datalist>
    </div>
  );
}

/**
 * Proper searchable dropdown: a trigger button (shows the current selection +
 * caret) that opens a filterable, keyboard-navigable list. Offline-safe, no
 * extra deps. Use where a native <select> is too long to scan.
 */
export function Combobox({
  value,
  onChange,
  options,
  id,
  placeholder,
  searchPlaceholder,
  disabled,
  className,
  testId,
}: {
  value: string;
  onChange: (id: string) => void;
  options: { id: string; label: string }[];
  id?: string;
  placeholder?: string;
  searchPlaceholder?: string;
  disabled?: boolean;
  className?: string;
  testId?: string;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [hi, setHi] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  const current = options.find((o) => o.id === value);
  const filtered = q
    ? options.filter((o) => o.label.toLowerCase().includes(q.toLowerCase()))
    : options;

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, [open]);
  useEffect(() => setHi(0), [q, open]);

  const pick = (oid: string) => {
    onChange(oid);
    setOpen(false);
    setQ('');
  };

  return (
    <div ref={ref} className={cn('combobox', className)}>
      <button
        type="button"
        id={id}
        data-testid={testId}
        className="combobox-trigger"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <span className={cn('combobox-value', !current && 'is-placeholder')}>
          {current?.label ?? placeholder ?? t('desk.choose')}
        </span>
        <ChevronDown size={15} className="combobox-caret" aria-hidden />
      </button>
      {open && (
        <div className="combobox-pop">
          <div className="combobox-search">
            <Search size={14} aria-hidden />
            <input
              autoFocus
              value={q}
              placeholder={searchPlaceholder ?? t('common.search')}
              aria-label={searchPlaceholder ?? t('common.search')}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  setHi((h) => Math.min(filtered.length - 1, h + 1));
                } else if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  setHi((h) => Math.max(0, h - 1));
                } else if (e.key === 'Enter') {
                  e.preventDefault();
                  if (filtered[hi]) pick(filtered[hi].id);
                } else if (e.key === 'Escape') {
                  setOpen(false);
                }
              }}
            />
          </div>
          <ul className="combobox-list" role="listbox">
            {filtered.length ? (
              filtered.map((o, i) => (
                <li key={o.id} role="option" aria-selected={o.id === value}>
                  <button
                    type="button"
                    className={cn('combobox-opt', i === hi && 'is-hi', o.id === value && 'is-sel')}
                    onMouseEnter={() => setHi(i)}
                    onClick={() => pick(o.id)}
                  >
                    {o.label}
                  </button>
                </li>
              ))
            ) : (
              <li className="combobox-empty">{t('common.empty')}</li>
            )}
          </ul>
        </div>
      )}
    </div>
  );
}

export function Meter({
  value,
  label,
  tone,
  showTicks = true,
  emptyLabel = 'Unavailable / Insufficient Evidence',
}: {
  value: number | null | undefined;
  label: string;
  tone?: string;
  showTicks?: boolean;
  emptyLabel?: string;
}) {
  const missing = value == null || Number.isNaN(value);
  const clamped = missing ? 0 : Math.min(100, Math.max(0, value));
  return (
    <div className={tone}>
      <div className="spread mb-1.5">
        <span className="text-xs font-medium text-[var(--slate)]">{label}</span>
        <b className="font-forensic text-xs font-semibold text-[var(--ink)]">
          {missing ? emptyLabel : `${clamped.toFixed(1)}%`}
        </b>
      </div>
      <div className="threshold-track" role="progressbar" aria-label={label} aria-valuenow={missing ? 0 : clamped} aria-valuemin={0} aria-valuemax={100}>
        {!missing && <div className="threshold-fill" style={{ width: `${clamped}%` }} />}
        {showTicks &&
          [25, 50, 75].map((mark) => (
            <span
              key={mark}
              className="threshold-tick"
              style={{ left: `${mark}%` }}
              title={`${mark}%`}
              aria-hidden
            />
          ))}
      </div>
      {showTicks && (
        <div className="mt-1 flex justify-between font-forensic text-[10px] text-[var(--muted)]" aria-hidden>
          <span>0</span>
          <span>25</span>
          <span>50</span>
          <span>75</span>
          <span>100</span>
        </div>
      )}
    </div>
  );
}
