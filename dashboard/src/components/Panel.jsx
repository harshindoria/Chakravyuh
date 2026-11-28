export default function Panel({ title, icon: Icon, right, children, className = '' }) {
  return (
    <section className={`rounded-lg border border-slate-800 bg-slate-900/50 ${className}`}>
      <div className="flex items-center gap-2 border-b border-slate-800 px-3 py-2">
        {Icon && <Icon size={14} className="text-slate-400" />}
        <h2 className="text-xs font-semibold tracking-widest text-slate-400 uppercase">{title}</h2>
        <div className="ml-auto">{right}</div>
      </div>
      <div className="p-3">{children}</div>
    </section>
  )
}
