import { useState } from 'react'
import { Lock } from 'lucide-react'

export default function TokenGate({ onSubmit, wrong }) {
  const [value, setValue] = useState('')
  return (
    <div className="flex h-full items-center justify-center bg-slate-950 p-6">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (value.trim()) onSubmit(value.trim())
        }}
        className="w-full max-w-sm space-y-4 rounded-lg border border-slate-800 bg-slate-900/70 p-6"
      >
        <div className="flex items-center gap-2 text-slate-200">
          <Lock size={18} className="text-red-400" />
          <h1 className="text-lg font-black tracking-[0.2em]">AI CHAKRAVYUH</h1>
        </div>
        <p className="text-sm text-slate-400">War Room access is restricted. Enter the SOC token.</p>
        {wrong && <p className="text-sm text-red-400">That token was not accepted.</p>}
        <input
          type="password"
          autoFocus
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="SOC token"
          className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 outline-none focus:border-slate-500"
        />
        <button type="submit" className="w-full rounded-md bg-red-600 py-2 text-sm font-semibold text-white hover:bg-red-500">
          Enter War Room
        </button>
      </form>
    </div>
  )
}
