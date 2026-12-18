export function PlatformTips() {
  const tips = [
    {
      title: 'WhatsApp & Telegram',
      advice: 'Long-press suspicious links to copy URLs without triggering preview generators or redirects.',
    },
    {
      title: 'SMS & Email',
      advice: 'Paste the full message text; URLs are extracted safely and confirmed before scanning.',
    },
    {
      title: 'Verification Lures',
      advice: 'Watch for urgent parcel notices, toll fees, or account lockouts hosted on lookalike domains.',
    },
  ];

  return (
    <article
      aria-labelledby="platform-guidance-heading"
      className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors duration-surface-enter"
    >
      <header className="flex items-center justify-between border-b border-light-outline-variant dark:border-dark-outline-variant pb-gutter-sm">
        <h3
          id="platform-guidance-heading"
          className="font-title text-title-sm text-light-on-surface dark:text-dark-on-surface"
        >
          Messaging Triage Tips
        </h3>
        <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary" aria-hidden="true">
          forum
        </span>
      </header>

      <div className="flex flex-col gap-gutter-sm">
        {tips.map((item) => (
          <div
            key={item.title}
            className="bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant rounded-sm p-gutter-sm transition-colors duration-surface-enter"
          >
            <span className="font-label text-label-sm text-light-primary dark:text-dark-primary block">
              {item.title}
            </span>
            <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant mt-0.5">
              {item.advice}
            </p>
          </div>
        ))}
      </div>
    </article>
  );
}
