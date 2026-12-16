/**
 * SCMS Global UI Enhancements & Password Strength Meter
 */
document.addEventListener('DOMContentLoaded', () => {
    // Mobile sidebar toggle
    const toggleBtn = document.getElementById('sidebarToggleBtn');
    const sidebar = document.getElementById('scmsSidebar');
    if (toggleBtn && sidebar) {
        toggleBtn.addEventListener('click', () => {
            sidebar.classList.toggle('show');
        });
    }

    // Password strength meter
    const pwInput = document.querySelector('[data-password-strength]');
    if (pwInput) {
        const bar = document.getElementById('pwStrengthBar');
        const label = document.getElementById('pwStrengthLabel');
        pwInput.addEventListener('input', () => {
            const val = pwInput.value || '';
            let score = 0;
            if (val.length >= 8) score++;
            if (/[A-Z]/.test(val)) score++;
            if (/[a-z]/.test(val)) score++;
            if (/[0-9]/.test(val)) score++;
            if (/[^A-Za-z0-9]/.test(val)) score++;

            const pct = (score / 5) * 100;
            if (bar) {
                bar.style.width = pct + '%';
                bar.className = 'progress-bar ' + (
                    score <= 2 ? 'bg-danger' : (score <= 4 ? 'bg-warning' : 'bg-success')
                );
            }
            if (label) {
                const texts = ['Very Weak', 'Weak', 'Fair', 'Good', 'Strong', 'University-Grade Strong'];
                label.textContent = val.length ? texts[score] : 'Enter at least 8 chars (upper, lower, number, symbol)';
            }
        });
    }

    // Confirm action buttons
    document.querySelectorAll('[data-confirm]').forEach((el) => {
        el.addEventListener('click', (e) => {
            const msg = el.getAttribute('data-confirm') || 'Are you sure?';
            if (!window.confirm(msg)) {
                e.preventDefault();
            }
        });
    });
});
