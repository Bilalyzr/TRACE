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
export function Meter({ value, label, tone }: { value: number; label: string; tone?: string }) {
  return (
    <div className={tone}>
      <div className="spread mb-2">
        <span>{label}</span>
        <b className="num">{value.toFixed(1)}%</b>
      </div>
      <progress aria-label={label} value={value} max={100} />
    </div>
  );
}
