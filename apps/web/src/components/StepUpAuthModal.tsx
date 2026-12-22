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
        <Dialog.Overlay className="fixed inset-0 z-50 overlay" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-full max-w-md -translate-x-1/2 -translate-y-1/2 rounded-lg border border-trace-border bg-white p-6 ">
          <div className="mb-3 flex items-center gap-2 ">
            <ShieldCheck className="h-5 w-5" />
            <Dialog.Title className="text-base font-semibold ">{t('auth.stepUpTitle')}</Dialog.Title>
          </div>
          <Dialog.Description className="mb-4 text-sm ">{t('auth.stepUpDesc')}</Dialog.Description>
          <div className="mb-5 rounded border border-trace-border bg-trace-bg p-3 text-xs ">
            <span className="font-semibold ">{user?.displayName}</span>
            <span className="ml-2 ">({user?.roles.join(', ')})</span>
          </div>
          <div className="flex justify-end gap-2">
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
