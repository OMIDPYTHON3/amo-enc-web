import { Toaster as Sonner, type ToasterProps } from "sonner";

function Toaster(props: ToasterProps) {
  return (
    <Sonner
      theme="dark"
      position="top-right"
      mobileOffset={{ top: "calc(4rem + env(safe-area-inset-top))", right: 12, bottom: 16, left: 12 }}
      closeButton
      richColors
      toastOptions={{
        classNames: {
          toast: "!rounded-xl !border-white/10 !bg-[oklch(0.17_0.01_165)] !text-foreground !shadow-2xl",
          description: "!text-muted-foreground",
        },
      }}
      {...props}
    />
  );
}

export { Toaster };
