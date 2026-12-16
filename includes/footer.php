<?php
declare(strict_types=1);
?>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
<script src="<?= e(appUrl('/assets/js/app.js')) ?>"></script>
<script src="<?= e(appUrl('/assets/js/webauthn.js')) ?>"></script>
<script>
document.addEventListener('DOMContentLoaded', () => {
    const markBtn = document.getElementById('markAllReadBtn');
    if (markBtn) {
        markBtn.addEventListener('click', async () => {
            const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
            const res = await fetch('<?= e(appUrl('/api/notifications.php')) ?>', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
                body: JSON.stringify({ action: 'mark_all_read' })
            });
            const data = await res.json();
            if (data.ok) {
                const badge = document.getElementById('navUnreadBadge');
                if (badge) badge.remove();
            }
        });
    }
});
</script>
<?php if (!empty($extraScripts)) echo $extraScripts; ?>
</body>
</html>
