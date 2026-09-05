from .pdg_slicer import pdg_backward_slice

def backward_slice(file_path: str, sink_line: int):
    return pdg_backward_slice(file_path, sink_line)
