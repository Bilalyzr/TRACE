import { AnimatePresence, motion } from 'motion/react';
import {
  Bell,
  ChevronDown,
  ChevronsRight,
  Database,
  FileUp,
  Files,
  LayoutDashboard,
  ListChecks,
  Network,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  X,
  type LucideIcon,
} from 'lucide-react';
import { NavLink } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { paths, sections } from '@/auth/access';

const ICONS: Record<string, LucideIcon> = {
  dashboard: LayoutDashboard,
  ingest: FileUp,
  lookup: Search,
  queue: ListChecks,
  registry: Database,
  graph: Network,
  notices: Files,
  monitoring: Bell,
  config: SlidersHorizontal,
  auditor: ShieldCheck,
};

const EASE = [0.22, 1, 0.36, 1] as const;
const MotionNavLink = motion.create(NavLink);

export interface RetractingSidebarProps {
  open: boolean;
  onToggleOpen: () => void;
  visible: (key: string) => boolean;
  counts: Record<string, number>;
  unitLabel: string;
  onNavigate?: () => void;
  onOpenAccount?: () => void;
  mobileDrawer?: boolean;
}

export function RetractingSidebar({
  open,
  onToggleOpen,
  visible,
  counts,
  unitLabel,
  onNavigate,
  onOpenAccount,
  mobileDrawer = false,
}: RetractingSidebarProps) {
  const { t } = useTranslation();
  const isOpen = mobileDrawer ? true : open;

  return (
    <motion.nav
      aria-label={t('desk.menu')}
      className="retract-nav"
      initial={false}
      animate={{ width: mobileDrawer ? '100%' : isOpen ? 236 : 60 }}
      transition={{ duration: 0.24, ease: EASE }}
    >
      <TitleSection
        open={isOpen}
        unitLabel={unitLabel}
        mobileDrawer={mobileDrawer}
        onClose={onNavigate}
        onOpenAccount={onOpenAccount}
      />

      <div className="retract-scroll space-y-1.5">
        {sections.map(
          ([label, ...keys]) =>
            keys.some(visible) && (
              <div key={label} className="pt-2 first:pt-0">
                <AnimatePresence initial={false} mode="wait">
                  {isOpen ? (
                    <motion.div
                      key="section-title"
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 0.14, ease: EASE }}
                      className="micro-label truncate px-2.5 pb-1 text-[var(--nav-text-muted)]"
                    >
                      {t('desk.' + label)}
                    </motion.div>
                  ) : (
                    <motion.div
                      key="section-rule"
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 0.14 }}
                      className="mx-2 my-1.5 border-t border-[var(--nav-border)]"
                      aria-hidden
                    />
                  )}
                </AnimatePresence>
                <div className="space-y-0.5">
                  {keys.filter(visible).map((k) => (
                    <Option
                      key={k}
                      routeKey={k}
                      Icon={ICONS[k]}
                      title={t('nav.' + k)}
                      to={paths[k]}
                      open={isOpen}
                      notifs={counts[k]}
                      onClick={onNavigate}
                      pillScope={mobileDrawer ? 'drawer' : 'rail'}
                    />
                  ))}
                </div>
              </div>
            ),
        )}
      </div>

      {!mobileDrawer && (
        <ToggleClose
          open={isOpen}
          onToggle={onToggleOpen}
          label={t(isOpen ? 'desk.collapse' : 'desk.expand')}
        />
      )}
    </motion.nav>
  );
}

function Option({
  routeKey,
  Icon,
  title,
  to,
  open,
  notifs,
  onClick,
  pillScope,
}: {
  routeKey: string;
  Icon: LucideIcon;
  title: string;
  to: string;
  open: boolean;
  notifs?: number;
  onClick?: () => void;
  pillScope: string;
}) {
  return (
    <MotionNavLink
      to={to}
      end={routeKey === 'dashboard'}
      onClick={onClick}
      title={!open ? (notifs ? `${title} (${notifs})` : title) : undefined}
      aria-label={title}
      className="retract-option group"
    >
      {({ isActive }) => (
        <>
          {isActive && (
            <motion.span
              layoutId={`sidebar-active-pill-${pillScope}`}
              aria-hidden
              transition={{ type: 'spring', stiffness: 400, damping: 36 }}
              className="pointer-events-none absolute inset-0 overflow-hidden rounded-[6px] border border-[var(--nav-border-lit)] bg-[var(--nav-surface-active)]"
            >
              <span className="absolute bottom-1 left-0 top-1 w-[3px] rounded-r bg-[var(--nav-accent-bar)] shadow-[0_0_12px_1px_rgba(56,189,248,0.85)]" />
            </motion.span>
          )}

          <div className="relative z-10 grid h-full w-11 shrink-0 place-content-center">
            <Icon
              size={16}
              strokeWidth={isActive ? 2.2 : 1.75}
              className={`transition-colors duration-150 ${
                isActive
                  ? 'text-[var(--accent)]'
                  : 'text-[var(--nav-text-muted)] group-hover:text-[var(--nav-text)]'
              }`}
            />
            {!!notifs && !open && (
              <span
                aria-hidden
                className="absolute right-2 top-2 size-2 rounded-full bg-[var(--nav-accent-bar)] ring-2 ring-[var(--nav-bg)]"
              />
            )}
          </div>

          <AnimatePresence initial={false}>
            {open && (
              <motion.span
                initial={{ opacity: 0, x: -4 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -4 }}
                transition={{ duration: 0.16, ease: EASE }}
                className={`relative z-10 truncate pr-8 text-[13px] ${
                  isActive
                    ? 'font-semibold text-[var(--nav-text)]'
                    : 'text-[var(--nav-text)]/85 group-hover:text-[var(--nav-text)]'
                }`}
              >
                {title}
              </motion.span>
            )}
          </AnimatePresence>

          <AnimatePresence initial={false}>
            {!!notifs && open && (
              <motion.span
                initial={{ scale: 0.75, opacity: 0 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ scale: 0.75, opacity: 0 }}
                style={{ y: '-50%' }}
                transition={{ duration: 0.15, ease: EASE }}
                className="font-forensic absolute right-2 top-1/2 z-10 grid h-[18px] min-w-[20px] place-content-center rounded border border-[var(--nav-border)] bg-[var(--nav-surface-active)] px-1 text-[10.5px] font-semibold text-[var(--nav-text)]"
              >
                {notifs}
              </motion.span>
            )}
          </AnimatePresence>
        </>
      )}
    </MotionNavLink>
  );
}

function TitleSection({
  open,
  unitLabel,
  mobileDrawer,
  onClose,
  onOpenAccount,
}: {
  open: boolean;
  unitLabel: string;
  mobileDrawer: boolean;
  onClose?: () => void;
  onOpenAccount?: () => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="mb-3 border-b border-[var(--nav-border)] pb-3">
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          onClick={onOpenAccount}
          title={!open ? `TRACE · ${unitLabel}` : undefined}
          className="flex min-w-0 flex-1 cursor-pointer items-center justify-between rounded-[6px] p-0.5 text-left transition-colors duration-150 hover:bg-[var(--nav-surface-hover)]"
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <Logo />
            <AnimatePresence initial={false}>
              {open && (
                <motion.div
                  initial={{ opacity: 0, x: -4 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -4 }}
                  transition={{ duration: 0.16, ease: EASE }}
                  className="min-w-0"
                >
                  <span className="block text-[13px] font-semibold tracking-[0.12em] text-white">
                    TRACE
                  </span>
                  <span className="font-forensic block truncate text-[10.5px] text-[var(--nav-text-muted)]">
                    {unitLabel}
                  </span>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
          {open && <ChevronDown size={14} className="mr-1.5 shrink-0 text-[var(--nav-text-muted)]" />}
        </button>

        {mobileDrawer && onClose && (
          <button
            type="button"
            className="grid size-8 shrink-0 place-content-center rounded-[6px] border border-[var(--nav-border)] bg-[var(--nav-surface-hover)] text-[var(--nav-text)]"
            onClick={onClose}
            aria-label={t('common.close')}
          >
            <X size={16} />
          </button>
        )}
      </div>
    </div>
  );
}

function Logo() {
  return (
    <div className="grid size-10 shrink-0 place-content-center rounded-[8px] border border-[var(--nav-border-lit)] bg-gradient-to-br from-[var(--accent)] to-[#0ea5e9] text-[#04121f] shadow-[0_0_16px_-4px_rgba(56,189,248,0.7)]">
      <svg
        width="18"
        height="20"
        viewBox="0 0 36 40"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.4"
        aria-hidden
      >
        <path d="M3 8L18 2L33 8V20Q33 30 18 38Q3 30 3 20Z" />
        <path d="M10 14H26M13 19H23M18 14V31M10 23L14 27M26 23L22 27" />
      </svg>
    </div>
  );
}

function ToggleClose({
  open,
  onToggle,
  label,
}: {
  open: boolean;
  onToggle: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      title={label}
      aria-label={label}
      aria-expanded={open}
      className="mt-2 flex w-full items-center rounded-[6px] border-t border-[var(--nav-border)] pt-2 text-[var(--nav-text-muted)] transition-colors duration-150 hover:bg-[var(--nav-surface-hover)] hover:text-[var(--nav-text)]"
    >
      <motion.div
        animate={{ rotate: open ? 180 : 0 }}
        transition={{ duration: 0.2, ease: EASE }}
        className="grid size-10 shrink-0 place-content-center"
      >
        <ChevronsRight size={16} />
      </motion.div>
      <AnimatePresence initial={false}>
        {open && (
          <motion.span
            initial={{ opacity: 0, x: -4 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: -4 }}
            transition={{ duration: 0.16, ease: EASE }}
            className="whitespace-nowrap text-[12px] font-medium"
          >
            {label}
          </motion.span>
        )}
      </AnimatePresence>
    </button>
  );
}
