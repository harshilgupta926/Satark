declare module 'pdfmake/build/pdfmake' {
  const pdfMake: {
    addVirtualFileSystem(files: Record<string, string>): void;
    createPdf(definition: Record<string, unknown>): { download(filename: string): void | Promise<void> };
  };
  export default pdfMake;
}

declare module 'pdfmake/build/vfs_fonts' {
  const virtualFileSystem: Record<string, string>;
  export default virtualFileSystem;
}
