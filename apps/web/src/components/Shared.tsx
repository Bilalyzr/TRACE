import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { ReactNode } from 'react';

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

export function Meter({
  value,
  label,
  tone,
  showTicks = true,
}: {
  value: number;
  label: string;
  tone?: string;
  showTicks?: boolean;
}) {
  const clamped = Math.min(100, Math.max(0, value));
  return (
    <div className={tone}>
      <div className="spread mb-1.5">
        <span className="text-xs font-medium text-[var(--slate)]">{label}</span>
        <b className="font-forensic text-xs font-semibold text-[var(--ink)]">{clamped.toFixed(1)}%</b>
      </div>
      <div className="threshold-track" role="progressbar" aria-label={label} aria-valuenow={clamped} aria-valuemin={0} aria-valuemax={100}>
        <div className="threshold-fill" style={{ width: `${clamped}%` }} />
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
