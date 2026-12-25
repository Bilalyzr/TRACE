import * as Dialog from '@radix-ui/react-dialog';
import { ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useAuth } from '@/auth/auth';
import { Button } from './ui';

export function StepUpAuthModal() {
  const { t } = useTranslation();
  const { stepUpOpen, confirmStepUpAuth, cancelStepUpAuth, user } = useAuth();

  return (
    <Dialog.Root open={stepUpOpen} onOpenChange={(open) => !open && cancelStepUpAuth()}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal max-w-md">
          <div className="flex items-center gap-2.5">
            <div className="grid size-8 place-content-center rounded-md border border-[var(--line)] bg-[var(--tint)] text-[var(--navy)]">
              <ShieldCheck size={17} />
            </div>
            <Dialog.Title className="text-[15px] font-semibold text-[var(--ink)]">
              {t('auth.stepUpTitle')}
            </Dialog.Title>
          </div>
          <Dialog.Description className="text-xs leading-relaxed text-[var(--slate)]">
            {t('auth.stepUpDesc')}
          </Dialog.Description>
          <div className="rounded-md border border-[var(--line)] bg-[var(--stone)] p-3 text-xs">
            <div className="font-semibold text-[var(--ink)]">{user?.displayName}</div>
            <div className="font-forensic mt-0.5 text-[11px] text-[var(--slate)]">
              {user?.roles.join(', ')} · {user?.unit} / {user?.district}
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-1">
            <Button variant="outline" onClick={cancelStepUpAuth}>
              {t('auth.cancel')}
            </Button>
            <Button variant="success" onClick={confirmStepUpAuth}>
              {t('auth.stepUpConfirm')}
            </Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
