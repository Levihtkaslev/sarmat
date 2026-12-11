import { useLayoutEffect, useState, type ReactNode } from 'react'

export function AnimatedPopup({ children }: { children: ReactNode }) {
  const [lastOpenContent, setLastOpenContent] = useState<ReactNode>(null)

  useLayoutEffect(() => {
    if (children) setLastOpenContent(children)
  }, [children])

  if (!children && !lastOpenContent) return null

  return (
    <div
      className={children ? 'animated-popup' : 'animated-popup is-exiting'}
      inert={!children}
      onAnimationEnd={(event) => {
        if (!children && event.animationName === 'rules-catalog-collapse') setLastOpenContent(null)
      }}
    >
      {children || lastOpenContent}
    </div>
  )
}
