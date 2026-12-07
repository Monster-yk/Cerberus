import DOMPurify from 'dompurify'

export function Bio({ html }: { html: string }) {
  return (
    <div>
      {/* ruleid: js.dangerously-set-inner-html */}
      <p dangerouslySetInnerHTML={{ __html: html }} />
      {/* ok: js.dangerously-set-inner-html */}
      <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
    </div>
  )
}
