$ErrorActionPreference = "Stop"

$modulePath = "C:\wamp64\www\wordpress\wp-content\plugins\ultraguard-security-suite\includes\modules"

# Mapping of dashicons to Font Awesome
$mappings = @{
    'dashicons-admin-generic' = 'fa-solid fa-sliders'
    'dashicons-admin-links' = 'fa-solid fa-link'
    'dashicons-admin-network' = 'fa-solid fa-globe'
    'dashicons-admin-settings' = 'fa-solid fa-gear'
    'dashicons-admin-users' = 'fa-solid fa-users'
    'dashicons-awards' = 'fa-solid fa-award'
    'dashicons-backup' = 'fa-solid fa-box-archive'
    'dashicons-bell' = 'fa-solid fa-bell'
    'dashicons-calendar-alt' = 'fa-solid fa-calendar-days'
    'dashicons-cart' = 'fa-solid fa-cart-shopping'
    'dashicons-chart-area' = 'fa-solid fa-chart-area'
    'dashicons-chart-bar' = 'fa-solid fa-chart-bar'
    'dashicons-clock' = 'fa-solid fa-clock'
    'dashicons-cloud' = 'fa-solid fa-cloud'
    'dashicons-cloud-upload' = 'fa-solid fa-cloud-arrow-up'
    'dashicons-code-standards' = 'fa-solid fa-code'
    'dashicons-controls-repeat' = 'fa-solid fa-rotate'
    'dashicons-dismiss' = 'fa-solid fa-xmark'
    'dashicons-editor-code' = 'fa-solid fa-code'
    'dashicons-filter' = 'fa-solid fa-filter'
    'dashicons-fingerprint' = 'fa-solid fa-fingerprint'
    'dashicons-flag' = 'fa-solid fa-flag'
    'dashicons-list-view' = 'fa-solid fa-list'
    'dashicons-lock' = 'fa-solid fa-lock'
    'dashicons-media-code' = 'fa-solid fa-file-code'
    'dashicons-media-document' = 'fa-solid fa-file-lines'
    'dashicons-networking' = 'fa-solid fa-network-wired'
    'dashicons-no' = 'fa-solid fa-ban'
    'dashicons-no-alt' = 'fa-solid fa-ban'
    'dashicons-plugins-checked' = 'fa-solid fa-puzzle-piece'
    'dashicons-rest-api' = 'fa-solid fa-plug'
    'dashicons-saved' = 'fa-solid fa-floppy-disk'
    'dashicons-search' = 'fa-solid fa-magnifying-glass'
    'dashicons-shield' = 'fa-solid fa-shield'
    'dashicons-shield-alt' = 'fa-solid fa-shield-halved'
    'dashicons-trash' = 'fa-solid fa-trash-can'
    'dashicons-unlock' = 'fa-solid fa-unlock'
    'dashicons-update' = 'fa-solid fa-arrows-rotate'
    'dashicons-upload' = 'fa-solid fa-upload'
    'dashicons-visibility' = 'fa-solid fa-eye'
    'dashicons-warning' = 'fa-solid fa-triangle-exclamation'
    'dashicons-wordpress' = 'fa-brands fa-wordpress'
    'dashicons-yes' = 'fa-solid fa-check'
    'dashicons-yes-alt' = 'fa-solid fa-circle-check'
    'dashicons-admin-home' = 'fa-solid fa-house'
    'dashicons-admin-collapse' = 'fa-solid fa-caret-down'
    'dashicons-admin-post' = 'fa-solid fa-file-lines'
    'dashicons-admin-appearance' = 'fa-solid fa-palette'
    'dashicons-admin-media' = 'fa-solid fa-photo-film'
    'dashicons-admin-tools' = 'fa-solid fa-wrench'
    'dashicons-admin-site-alt' = 'fa-solid fa-globe'
    'dashicons-admin-multisite' = 'fa-solid fa-network-wired'
    'dashicons-admin-page' = 'fa-solid fa-file'
    'dashicons-admin-plugins' = 'fa-solid fa-puzzle-piece'
    'dashicons-admin-comments' = 'fa-solid fa-comments'
    'dashicons-admin-customizer' = 'fa-solid fa-paintbrush'
    'dashicons-appearance' = 'fa-solid fa-palette'
    'dashicons-arrow-down' = 'fa-solid fa-arrow-down'
    'dashicons-arrow-down-alt' = 'fa-solid fa-arrow-down'
    'dashicons-arrow-down-alt2' = 'fa-solid fa-arrow-down'
    'dashicons-arrow-left' = 'fa-solid fa-arrow-left'
    'dashicons-arrow-left-alt' = 'fa-solid fa-arrow-left'
    'dashicons-arrow-left-alt2' = 'fa-solid fa-arrow-left'
    'dashicons-arrow-right' = 'fa-solid fa-arrow-right'
    'dashicons-arrow-right-alt' = 'fa-solid fa-arrow-right'
    'dashicons-arrow-right-alt2' = 'fa-solid fa-arrow-right'
    'dashicons-arrow-up' = 'fa-solid fa-arrow-up'
    'dashicons-arrow-up-alt' = 'fa-solid fa-arrow-up'
    'dashicons-arrow-up-alt2' = 'fa-solid fa-arrow-up'
    'dashicons-art' = 'fa-solid fa-palette'
    'dashicons-book' = 'fa-solid fa-book'
    'dashicons-book-alt' = 'fa-solid fa-book-open'
    'dashicons-building' = 'fa-solid fa-building'
    'dashicons-businessman' = 'fa-solid fa-user-tie'
    'dashicons-businessperson' = 'fa-solid fa-user-tie'
    'dashicons-businesswoman' = 'fa-solid fa-user-tie'
    'dashicons-button' = 'fa-solid fa-square'
    'dashicons-calendar' = 'fa-solid fa-calendar'
    'dashicons-camera' = 'fa-solid fa-camera'
    'dashicons-carrot' = 'fa-solid fa-carrot'
    'dashicons-category' = 'fa-solid fa-layer-group'
    'dashicons-chart-line' = 'fa-solid fa-chart-line'
    'dashicons-chart-pie' = 'fa-solid fa-chart-pie'
    'dashicons-clipboard' = 'fa-solid fa-clipboard'
    'dashicons-cloud-saved' = 'fa-solid fa-cloud-arrow-up'
    'dashicons-collapse' = 'fa-solid fa-caret-down'
    'dashicons-columns' = 'fa-solid fa-columns'
    'dashicons-cover-image' = 'fa-solid fa-image'
    'dashicons-dashboard' = 'fa-solid fa-gauge-high'
    'dashicons-database' = 'fa-solid fa-database'
    'dashicons-database-add' = 'fa-solid fa-database'
    'dashicons-database-export' = 'fa-solid fa-database'
    'dashicons-database-import' = 'fa-solid fa-database'
    'dashicons-database-remove' = 'fa-solid fa-database'
    'dashicons-database-view' = 'fa-solid fa-database'
    'dashicons-desktop' = 'fa-solid fa-desktop'
    'dashicons-download' = 'fa-solid fa-download'
    'dashicons-dragger' = 'fa-solid fa-grip-lines'
    'dashicons-edit' = 'fa-solid fa-pen'
    'dashicons-edit-large' = 'fa-solid fa-pen-to-square'
    'dashicons-edit-page' = 'fa-solid fa-pen-to-square'
    'dashicons-editor-aligncenter' = 'fa-solid fa-align-center'
    'dashicons-editor-alignleft' = 'fa-solid fa-align-left'
    'dashicons-editor-alignright' = 'fa-solid fa-align-right'
    'dashicons-editor-bold' = 'fa-solid fa-bold'
    'dashicons-editor-break' = 'fa-solid fa-arrows-left-right-to-line'
    'dashicons-editor-contract' = 'fa-solid fa-compress'
    'dashicons-editor-copy' = 'fa-solid fa-copy'
    'dashicons-editor-customchar' = 'fa-solid fa-font'
    'dashicons-editor-expand' = 'fa-solid fa-expand'
    'dashicons-editor-help' = 'fa-solid fa-circle-question'
    'dashicons-editor-indent' = 'fa-solid fa-indent'
    'dashicons-editor-insertmore' = 'fa-solid fa-plus'
    'dashicons-editor-italic' = 'fa-solid fa-italic'
    'dashicons-editor-justify' = 'fa-solid fa-align-justify'
    'dashicons-editor-kitchensink' = 'fa-solid fa-border-all'
    'dashicons-editor-ltr' = 'fa-solid fa-left-right'
    'dashicons-editor-ol' = 'fa-solid fa-list-ol'
    'dashicons-editor-ol-rtl' = 'fa-solid fa-list-ol'
    'dashicons-editor-outdent' = 'fa-solid fa-outdent'
    'dashicons-editor-paragraph' = 'fa-solid fa-paragraph'
    'dashicons-editor-paste-text' = 'fa-solid fa-paste'
    'dashicons-editor-paste-word' = 'fa-solid fa-paste'
    'dashicons-editor-quote' = 'fa-solid fa-quote-left'
    'dashicons-editor-removeformatting' = 'fa-solid fa-eraser'
    'dashicons-editor-rtl' = 'fa-solid fa-right-left'
    'dashicons-editor-spellcheck' = 'fa-solid fa-spell-check'
    'dashicons-editor-strikethrough' = 'fa-solid fa-strikethrough'
    'dashicons-editor-table' = 'fa-solid fa-table'
    'dashicons-editor-textcolor' = 'fa-solid fa-palette'
    'dashicons-editor-ul' = 'fa-solid fa-list-ul'
    'dashicons-editor-underline' = 'fa-solid fa-underline'
    'dashicons-editor-unlink' = 'fa-solid fa-link-slash'
    'dashicons-editor-video' = 'fa-solid fa-video'
    'dashicons-ellipsis' = 'fa-solid fa-ellipsis'
    'dashicons-embed-audio' = 'fa-solid fa-headphones'
    'dashicons-embed-generic' = 'fa-solid fa-puzzle-piece'
    'dashicons-embed-photo' = 'fa-solid fa-image'
    'dashicons-embed-post' = 'fa-solid fa-file-lines'
    'dashicons-embed-video' = 'fa-solid fa-video'
    'dashicons-excerpt-view' = 'fa-solid fa-eye'
    'dashicons-exit' = 'fa-solid fa-right-from-bracket'
    'dashicons-expand' = 'fa-solid fa-expand'
    'dashicons-external' = 'fa-solid fa-arrow-up-right-from-square'
    'dashicons-facebook' = 'fa-brands fa-facebook'
    'dashicons-facebook-alt' = 'fa-brands fa-facebook'
    'dashicons-feedback' = 'fa-solid fa-comment'
    'dashicons-format-aside' = 'fa-solid fa-file'
    'dashicons-format-audio' = 'fa-solid fa-headphones'
    'dashicons-format-chat' = 'fa-solid fa-comments'
    'dashicons-format-gallery' = 'fa-solid fa-images'
    'dashicons-format-image' = 'fa-solid fa-image'
    'dashicons-format-quote' = 'fa-solid fa-quote-left'
    'dashicons-format-status' = 'fa-solid fa-circle-info'
    'dashicons-format-video' = 'fa-solid fa-video'
    'dashicons-forms' = 'fa-solid fa-list-check'
    'dashicons-fullscreen-alt' = 'fa-solid fa-expand'
    'dashicons-fullscreen-exit-alt' = 'fa-solid fa-compress'
    'dashicons-groups' = 'fa-solid fa-users'
    'dashicons-hammer' = 'fa-solid fa-hammer'
    'dashicons-heart' = 'fa-solid fa-heart'
    'dashicons-hidden' = 'fa-solid fa-eye-slash'
    'dashicons-hourglass' = 'fa-solid fa-hourglass-half'
    'dashicons-id' = 'fa-solid fa-id-badge'
    'dashicons-id-alt' = 'fa-solid fa-id-card'
    'dashicons-image-crop' = 'fa-solid fa-crop'
    'dashicons-image-flip-horizontal' = 'fa-solid fa-arrows-left-right'
    'dashicons-image-flip-vertical' = 'fa-solid fa-arrows-up-down'
    'dashicons-image-rotate' = 'fa-solid fa-rotate'
    'dashicons-image-rotate-left' = 'fa-solid fa-rotate-left'
    'dashicons-image-rotate-right' = 'fa-solid fa-rotate-right'
    'dashicons-images-alt' = 'fa-solid fa-images'
    'dashicons-images-alt2' = 'fa-solid fa-images'
    'dashicons-index-card' = 'fa-solid fa-id-card'
    'dashicons-info' = 'fa-solid fa-circle-info'
    'dashicons-info-outline' = 'fa-solid fa-circle-info'
    'dashicons-insert' = 'fa-solid fa-plus'
    'dashicons-insert-after' = 'fa-solid fa-arrow-down'
    'dashicons-insert-before' = 'fa-solid fa-arrow-up'
    'dashicons-instagram' = 'fa-brands fa-instagram'
    'dashicons-translation' = 'fa-solid fa-language'
    'dashicons-leftright' = 'fa-solid fa-arrows-left-right'
    'dashicons-lightbulb' = 'fa-solid fa-lightbulb'
    'dashicons-link' = 'fa-solid fa-link'
    'dashicons-location' = 'fa-solid fa-location-dot'
    'dashicons-location-alt' = 'fa-solid fa-location-dot'
    'dashicons-marker' = 'fa-solid fa-marker'
    'dashicons-media-archive' = 'fa-solid fa-box-archive'
    'dashicons-media-audio' = 'fa-solid fa-headphones'
    'dashicons-media-default' = 'fa-solid fa-file'
    'dashicons-media-interactive' = 'fa-solid fa-gamepad'
    'dashicons-media-spreadsheet' = 'fa-solid fa-file-excel'
    'dashicons-media-text' = 'fa-solid fa-file-word'
    'dashicons-media-video' = 'fa-solid fa-video'
    'dashicons-megaphone' = 'fa-solid fa-bullhorn'
    'dashicons-menu' = 'fa-solid fa-bars'
    'dashicons-menu-alt' = 'fa-solid fa-bars'
    'dashicons-microphone' = 'fa-solid fa-microphone'
    'dashicons-minus' = 'fa-solid fa-minus'
    'dashicons-minus-alt' = 'fa-solid fa-minus'
    'dashicons-money' = 'fa-solid fa-money-bill'
    'dashicons-move' = 'fa-solid fa-arrows'
    'dashicons-nametag' = 'fa-solid fa-tag'
    'dashicons-open-folder' = 'fa-solid fa-folder-open'
    'dashicons-palmtree' = 'fa-solid fa-tree'
    'dashicons-paperclip' = 'fa-solid fa-paperclip'
    'dashicons-performance' = 'fa-solid fa-gauge-high'
    'dashicons-phone' = 'fa-solid fa-phone'
    'dashicons-playlist-audio' = 'fa-solid fa-list'
    'dashicons-playlist-video' = 'fa-solid fa-list'
    'dashicons-plus' = 'fa-solid fa-plus'
    'dashicons-plus-alt' = 'fa-solid fa-plus'
    'dashicons-plus-alt2' = 'fa-solid fa-plus'
    'dashicons-portfolio' = 'fa-solid fa-briefcase'
    'dashicons-post-status' = 'fa-solid fa-file'
    'dashicons-pressthis' = 'fa-solid fa-pen-nib'
    'dashicons-products' = 'fa-solid fa-box'
    'dashicons-randomize' = 'fa-solid fa-shuffle'
    'dashicons-redo' = 'fa-solid fa-rotate-right'
    'dashicons-remove' = 'fa-solid fa-xmark'
    'dashicons-rss' = 'fa-solid fa-rss'
    'dashicons-schedule' = 'fa-solid fa-clock'
    'dashicons-screenoptions' = 'fa-solid fa-sliders'
    'dashicons-share' = 'fa-solid fa-share'
    'dashicons-share-alt' = 'fa-solid fa-share-nodes'
    'dashicons-share-alt2' = 'fa-solid fa-share-nodes'
    'dashicons-shortcode' = 'fa-solid fa-code'
    'dashicons-slides' = 'fa-solid fa-images'
    'dashicons-smartphone' = 'fa-solid fa-mobile-screen'
    'dashicons-smiley' = 'fa-solid fa-face-smile'
    'dashicons-sort' = 'fa-solid fa-arrow-down-wide-short'
    'dashicons-sos' = 'fa-solid fa-life-ring'
    'dashicons-star-empty' = 'fa-regular fa-star'
    'dashicons-star-filled' = 'fa-solid fa-star'
    'dashicons-star-half' = 'fa-solid fa-star-half'
    'dashicons-sticky' = 'fa-solid fa-thumbtack'
    'dashicons-store' = 'fa-solid fa-store'
    'dashicons-tablet' = 'fa-solid fa-tablet-screen-button'
    'dashicons-tag' = 'fa-solid fa-tag'
    'dashicons-tagcloud' = 'fa-solid fa-tags'
    'dashicons-testimonial' = 'fa-solid fa-quote-right'
    'dashicons-text' = 'fa-solid fa-font'
    'dashicons-text-page' = 'fa-solid fa-file-lines'
    'dashicons-thumbs-down' = 'fa-solid fa-thumbs-down'
    'dashicons-thumbs-up' = 'fa-solid fa-thumbs-up'
    'dashicons-tickets' = 'fa-solid fa-ticket'
    'dashicons-tickets-alt' = 'fa-solid fa-ticket'
    'dashicons-twitter' = 'fa-brands fa-twitter'
    'dashicons-undo' = 'fa-solid fa-rotate-left'
    'dashicons-universal-access' = 'fa-solid fa-universal-access'
    'dashicons-universal-access-alt' = 'fa-solid fa-universal-access'
    'dashicons-update-alt' = 'fa-solid fa-arrows-rotate'
    'dashicons-vault' = 'fa-solid fa-building-columns'
    'dashicons-video-alt' = 'fa-solid fa-video'
    'dashicons-video-alt2' = 'fa-solid fa-video'
    'dashicons-video-alt3' = 'fa-solid fa-video'
    'dashicons-welcome-add-page' = 'fa-solid fa-file-circle-plus'
    'dashicons-welcome-comments' = 'fa-solid fa-comments'
    'dashicons-welcome-learn-more' = 'fa-solid fa-circle-info'
    'dashicons-welcome-view-site' = 'fa-solid fa-globe'
    'dashicons-welcome-widgets-menus' = 'fa-solid fa-puzzle-piece'
    'dashicons-welcome-write-blog' = 'fa-solid fa-pen'
    'dashicons-wordpress-alt' = 'fa-brands fa-wordpress'
}

# Sort by length descending to replace longer matches first
$sortedKeys = $mappings.Keys | Sort-Object Length -Descending

# Get all PHP files
$files = Get-ChildItem -Path $modulePath -Filter "*.php" -Recurse

$totalReplacements = 0
$filesModified = 0
$failedFiles = @()

foreach ($file in $files) {
    # Read file as bytes to preserve exact encoding
    $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    $content = [System.Text.Encoding]::UTF8.GetString($bytes)
    $originalContent = $content
    $fileReplacements = 0
    
    foreach ($dashicon in $sortedKeys) {
        $faIcon = $mappings[$dashicon]
        # Use word boundary to match only complete icon class names
        $pattern = '\b' + [regex]::Escape($dashicon) + '\b'
        if ($content -match $pattern) {
            $count = ([regex]::Matches($content, $pattern)).Count
            $content = $content -replace $pattern, $faIcon
            $fileReplacements += $count
        }
    }
    
    if ($fileReplacements -gt 0) {
        # Write file preserving encoding (no BOM)
        $newBytes = [System.Text.Encoding]::UTF8.GetBytes($content)
        [System.IO.File]::WriteAllBytes($file.FullName, $newBytes)
        
        # Verify PHP syntax
        $syntaxCheck = php -l $file.FullName 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Host "SYNTAX ERROR in $($file.Name): $syntaxCheck" -ForegroundColor Red
            $failedFiles += $file.FullName
            # Restore original content
            $originalBytes = [System.Text.Encoding]::UTF8.GetBytes($originalContent)
            [System.IO.File]::WriteAllBytes($file.FullName, $originalBytes)
        } else {
            $totalReplacements += $fileReplacements
            $filesModified++
            Write-Host "OK: $($file.Name): $fileReplacements replacements" -ForegroundColor Green
        }
    }
}

Write-Host "`n=== MIGRATION SUMMARY ===" -ForegroundColor Cyan
Write-Host "Files modified: $filesModified" -ForegroundColor Cyan
Write-Host "Total replacements: $totalReplacements" -ForegroundColor Cyan
if ($failedFiles.Count -gt 0) {
    Write-Host "Failed files: $($failedFiles.Count)" -ForegroundColor Red
    foreach ($f in $failedFiles) {
        Write-Host "  - $f" -ForegroundColor Red
    }
}
