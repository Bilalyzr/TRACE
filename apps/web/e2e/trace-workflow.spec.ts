import { expect, test } from '@playwright/test';

for (const lang of ['en', 'ta'] as const) {
  test(`end-to-end TRACE workflow in ${lang.toUpperCase()} locale`, async ({ page }) => {
    await page.goto('/');
    await page.getByTestId('public-officer-login').click();
    await expect(page).toHaveURL(/\/login$/);

    // Switch locale on login screen when testing Tamil
    if (lang === 'ta') {
      await page.getByTestId('login-lang-toggle').click();
      await expect(page.locator('html')).toHaveAttribute('lang', 'ta');
    }

    // 1. Login as Supervisor -> /dashboard
    await page.getByTestId('login-persona-supervisor').click();
    await expect(page).toHaveURL(/\/dashboard$/);
    await expect(
      page.getByRole('link', { name: lang === 'en' ? 'Batch Ingestion' : 'தொகுப்பு பதிவேற்றம்' }),
    ).toBeVisible();

    // 2. Upload batch & confirm mapping
    await page
      .getByRole('link', { name: lang === 'en' ? 'Batch Ingestion' : 'தொகுப்பு பதிவேற்றம்' })
      .click();
    await page.getByTestId('ingest-upload-btn').click();
    await expect(page.getByTestId('confirm-mapping-btn')).toBeVisible();
    await page.getByTestId('confirm-mapping-btn').click();

    // 3. Review Queue -> open ind-apex-a -> submit verification
    await page
      .getByRole('link', { name: lang === 'en' ? 'Review Queue' : 'மதிப்பாய்வு வரிசை' })
      .click();
    await page.getByTestId('open-indicator-ind-apex-a').click();
    await page.getByTestId('verify-remarks-input').fill('Confirmed via desktop/mobile capture & UPI QR.');
    await page.getByTestId('submit-verification-btn').click();
    await expect(page.getByTestId('verification-saved-banner')).toBeVisible();

    // 4. Explore Cytoscape Graph Explorer & approve weak link hypothesis
    await page
      .getByRole('link', {
        name: lang === 'en' ? 'Graph Explorer' : 'உள்கட்டமைப்பு வரைபடம்',
      })
      .click();
    await expect(page.getByTestId('cytoscape-canvas')).toBeVisible();
    await expect(page.getByTestId('cytoscape-canvas').locator('canvas').first()).toBeVisible();

    // 5. Draft Notice on ind-sbi-fake (verified by usr-supervisor-01) -> verify four-eyes blocks self-approval
    await page.goto('/notices?indicator=ind-sbi-fake');
    await page.getByTestId('generate-notice-btn').click();
    await expect(page.getByTestId('notice-status-badge')).toBeVisible();
    await expect(page.getByTestId('approve-notice-btn')).toBeDisabled();
    await expect(page.getByTestId('notice-blocked-reason')).toBeVisible();

    // Switch to distinct legal_reviewer for four-eyes approval
    await page.evaluate(() => window.sessionStorage.clear());
    await page.goto('/login');
    if (lang === 'ta') {
      await expect(page.locator('html')).toHaveAttribute('lang', 'ta');
    }
    await page.getByTestId('login-persona-legal_reviewer').click();
    await page.goto('/notices?indicator=ind-sbi-fake');
    // Review the supervisor's saved draft without regenerating it.
    await expect(page.getByTestId('approve-notice-btn')).toBeEnabled();
    await page.getByTestId('approve-notice-btn').click();
    await expect(page.getByTestId('notice-status-badge')).toContainText(
      lang === 'en' ? 'Finalized' : 'இறுதிசெய்யப்பட்டது',
    );

    // Audit is a separate read-only role.
    await page.evaluate(() => window.sessionStorage.clear());
    await page.goto('/login');
    await page.getByTestId('login-persona-auditor').click();
    // 6. Verify Audit Chain in Auditor Console
    await page
      .getByRole('link', { name: lang === 'en' ? 'Auditor Console' : 'தணிக்கை பணியகம்' })
      .click();
    await page.getByTestId('verify-chain-btn').click();
    await expect(page.getByTestId('chain-status-banner')).toBeVisible();
  });
}
