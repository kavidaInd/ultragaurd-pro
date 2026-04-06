(function ($) {
    'use strict';

    // Subscribe to SSE channel when page loads
    if (window.UltraGuardRealtime) {
        window.UltraGuardRealtime.subscribe('uptime_monitor_uptime_status');
    }

    $(document).on('click', '[data-ajax-action="ultraguard_uptime_check_now"]', function () {
        // Force refresh SSE channel after manual check
        if (window.UltraGuardRealtime) {
            window.UltraGuardRealtime.forceRefresh('uptime_monitor_uptime_status');
        }
    });
})(jQuery);
